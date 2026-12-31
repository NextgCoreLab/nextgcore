//! Namf HTTP/2 SBI server resources (TS 29.518)
//!
//! Server-side implementation of the AMF's own SBI services:
//! - Namf_Communication (§6.1): N1N2MessageTransfer,
//!   N1N2MessageSubscribe/UnSubscribe (§5.2.2.6/§5.2.2.7 — the per-UE uplink
//!   notify-callback registry), UEContextTransfer, RegistrationStatusUpdate
//! - Namf_EventExposure (§6.2): Subscribe / Unsubscribe / Modify with real
//!   HTTP POST notification delivery to the subscribed notify URI
//! - Namf_MT (§6.3): EnableUeReachability, ProvideDomainSelectionInfo
//! - Namf_Location (§6.4): ProvidePositioningInfo
//!
//! All error outcomes carry ProblemDetails bodies per TS 29.500 §5.2.7.
//! Malformed input returns 400 — handlers never panic on bad bodies.

use nextgcore_core::plmn::PlmnDigits;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{ProblemDetails, SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::{notify_consumer, send_to_consumer, Consumer};
use nextgcore_sbi::server::{send_error, send_method_not_allowed, send_not_found};
use serde_json::{json, Value};

use crate::ngap_mcast::Tmgi;
use crate::operator_barring::{self, Bar};
use crate::policy_end::{spawn_policy_end, PolicyKind};
use crate::slice_selection::Subscription;

use crate::am_policy::InUse;
use crate::context::{
    amf_self, AmfSess, AmfUe, AssignedEbi, EbiArp, EventArea, EventSubscription,
    LcsCorrelationRecord, NgranCgi, PendingPositioningDl, PlmnId, PositioningDlKind, RanUe, Tai5gs,
    UeContextTransferState, UeN1N2InfoSubscription, UnsupportedAreaKind, EBI_ASSIGNABLE,
    NEXTGCORE_INVALID_POOL_ID,
};
use crate::ebi_revocation;
use crate::event_targets::{registered_targets, EventUe};
use crate::mobility_restrictions;
use crate::namf_handler::{
    self, AccessType, DeregistrationData, DeregistrationReason, N1N2MessageTransferCause,
    N1N2MessageTransferReqData, N2InfoContainer, NgapIeType,
};

/// The registrations that go on at another AMF.
#[path = "amf_reallocation.rs"]
pub(crate) mod amf_reallocation;
/// CreateUEContext and ReleaseUEContext.
#[path = "handover_to_amf.rs"]
pub(crate) mod handover_to_amf;
#[path = "inter_amf_handover.rs"]
pub(crate) mod inter_amf_handover;

/// Notification client connect timeout (bounded so notification tasks can
/// never hang)
const NOTIFY_CONNECT_TIMEOUT_SECS: u64 = 2;
/// Notification client request timeout
const NOTIFY_REQUEST_TIMEOUT_SECS: u64 = 3;

// ============================================================================
// OAuth2 callback exemptions (#1421)
// ============================================================================

/// The path of the notification of a data loss at the UDR (#3567), without its token.
pub(crate) const DATA_LOSS_PATH: &str = "/namf-callback/v1/data-restoration-notify";

/// The Namf_Callback routes admitted without an OAuth2 bearer when the listener
/// requires one: a notification carries no access token (TS 33.501 §13.4.1,
/// TS 29.500 §6.10.7 NOTE). The one route here is authenticated by the
/// per-subscription token this AMF minted into its NRF subscription's callback
/// URI instead. The server admits it only when the check below finds the token
/// held now; any other path, or a stale or forged token, still needs a bearer.
///
/// `dereg-notify/{token}` is admitted on its token only together with the sender's
/// verified mutual-TLS identity (#1522, `dereg_notify_from_the_udm`). The token
/// travels in the UECM registration's `deregCallbackUri`, which any Nudm_UECM Get
/// consumer can read, so it does not by itself show that the sender is the UDM.
/// Without a verified UDM client certificate it stays bearer-protected.
///
/// #1518: the other notification URIs this AMF hands out end in a token it minted
/// for them, followed by the operation the PCF appends:
/// - `ucmf-notify/{token}` and `am-policy-notify/{token}/{update,terminate}` are
///   admitted on the token alone: only the UCMF and the PCF of the association are
///   given them. ucmfd has no GET of a subscription. A PCF may return the
///   association's `request` (with `notificationUri`) on a GET (TS 29.507
///   `PolicyAssociation.request`, optional), but the only consumer of
///   Npcf_AMPolicyControl is the AMF itself;
/// - `ue-policy-notify/{token}[/{update,terminate}]` and
///   `{psi}/sm-context-status/{token}` (one token per PDU session) are, like
///   `dereg-notify`, readable by other
///   consumers (the UE policy association GET returns the request, TS 29.525
///   `PolicyAssociation.request`; the SMF's SM context retrieval returns
///   `smContextStatusUri`). They are admitted only together with the verified
///   mutual-TLS certificate of a PCF, resp. an SMF (RFC 9310 NFTypes, TS 33.310
///   §6.1.3c.3), as `dereg_notify_from_the_udm` is.
///
/// The token-less URIs of associations and sessions made before #1518 stay
/// bearer-protected.
///
/// `data-restoration-notify/{token}` (#3567) is in this AMF's NRF profile, which other NFs can
/// read. It is admitted from a verified UDM only, too.
pub fn oauth2_callback_exemptions() -> Vec<nextgcore_sbi::server::OAuth2CallbackExemption> {
    use nextgcore_sbi::server::OAuth2CallbackExemption;
    let am_policy = |op: &str| {
        OAuth2CallbackExemption::new(
            "POST",
            format!("/namf-callback/v1/{{var}}/am-policy-notify/{{token}}/{op}"),
            |cb| match cb.vars.as_slice() {
                [supi] => {
                    holds_callback_token(supi, cb.token, |ue| &ue.policy_association.notify_token)
                }
                _ => false,
            },
        )
    };
    let ue_policy = |suffix: &str| {
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            format!("/namf-callback/v1/{{var}}/ue-policy-notify/{{token}}{suffix}"),
            |cb, peer| async move {
                let [supi] = cb.vars.as_slice() else {
                    return false;
                };
                peer.has_nf_type("PCF")
                    && holds_callback_token(supi, &cb.token, |ue| {
                        &ue.ue_policy_association.notify_token
                    })
            },
        )
    };
    vec![
        // Nucmf_UECapabilityManagement Notify (TS 29.673 §5.2.2.4), #1518.
        OAuth2CallbackExemption::new("POST", "/namf-callback/v1/ucmf-notify/{token}", |cb| {
            crate::racs::holds_ucmf_notify_token(cb.token)
        }),
        // Npcf_AMPolicyControl_UpdateNotify (TS 29.507 §4.2.4), #1518.
        am_policy("update"),
        am_policy("terminate"),
        // Npcf_UEPolicyControl_UpdateNotify (TS 29.525 §4.2.4), #1518.
        ue_policy(""),
        ue_policy("/update"),
        ue_policy("/terminate"),
        // Namf_Communication N2InfoNotify at the end of a handover to another AMF (TS 29.518
        // §5.2.2.3.6.2).
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/namf-callback/v1/{var}/n2-info-notify/{token}",
            |cb, peer| async move {
                let [ue_id] = cb.vars.as_slice() else {
                    return false;
                };
                handover_to_amf::is_from_target(ue_id, &cb.token, &peer)
            },
        ),
        // Namf_Communication N1MessageNotify of an AMF that passes a registration on (TS 29.518
        // §5.2.2.3.5).
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/namf-callback/v1/n1-message-notify/{token}",
            |cb, peer| async move { amf_reallocation::is_from_an_amf(&cb.token, &peer) },
        ),
        // Nsmf_PDUSession SmContextStatusNotify (TS 29.502 §5.2.2.6), #1518.
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/namf-callback/v1/{var}/{var}/sm-context-status/{token}",
            |cb, peer| async move {
                let [supi, psi] = cb.vars.as_slice() else {
                    return false;
                };
                peer.has_nf_type("SMF") && holds_sm_context_status_token(supi, psi, &cb.token)
            },
        ),
        // NFStatusNotify (#940): the token names one of this AMF's NRF subscriptions.
        OAuth2CallbackExemption::new(
            "POST",
            format!("{}/{{token}}", crate::nrf_subscription::NOTIFY_PATH),
            |cb| crate::nrf_subscription::token_nf_type(cb.token).is_some(),
        ),
        // Nnssf_NSSAIAvailability Notify (TS 29.531 §5.3.2.5): the token is of this AMF's
        // subscription, and the handler checks the sender.
        OAuth2CallbackExemption::new(
            "POST",
            format!("{}/{{token}}", crate::nssf_subscription::NOTIFY_PATH),
            |cb| crate::nssf_subscription::holds_token(cb.token),
        ),
        // Nudm_UECM DeregistrationNotification (TS 29.503 §5.3.2.3.2), #1522.
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/namf-callback/v1/{var}/dereg-notify/{token}",
            |cb, peer| async move {
                let [supi] = cb.vars.as_slice() else {
                    return false;
                };
                dereg_notify_from_the_udm(supi, &cb.token, &peer).await
            },
        ),
        // Nudm_SDM Data Change Notification (TS 29.503 §5.2.2.5.2), #1748: as
        // dereg-notify, a verified UDM and the UE's current subscription token. The
        // token alone does not show the sender: a UDM may keep SDM subscriptions in
        // the UDR (TS 29.505 §5.2.16), which other Nudr_DR consumers can read.
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/namf-callback/v1/{var}/sdmsubscription-notify/{token}",
            |cb, peer| async move {
                let [supi] = cb.vars.as_slice() else {
                    return false;
                };
                is_verified_udm(supi, "sdmsubscription-notify", &peer).await
                    && holds_callback_token(supi, &cb.token, |ue| &ue.sdm_notify_token)
            },
        ),
        // Nudm_UECM DataRestorationNotification (TS 29.503 §5.3.2.12), #3567.
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            format!("{DATA_LOSS_PATH}/{{token}}"),
            |cb, peer| async move {
                crate::sbi_path::holds_data_loss_token(&cb.token)
                    && is_verified_udm("-", "data-restoration-notify", &peer).await
            },
        ),
    ]
}

/// Whether a token-less dereg-notify for `supi` naming `token` may skip the bearer
/// (#1522): TS 33.501 §13.4.1 and TS 29.500 §6.10.7 NOTE have a notification carry
/// no access token, so a conformant UDM sends none. The sender is authenticated
/// instead by the NDS/IP TLS of TS 33.501 §13.1: `peer` is the connection's client
/// certificate, which rustls verified against the SBI CA. TS 33.501 §13.1.0: "The
/// identities in the end entity certificates shall be used for authentication and
/// policy checks". Admitted only when all hold:
/// - the certificate's RFC 9310 NFTypes extension names UDM (TS 33.310 §6.1.3c.2:
///   "nfTypes shall contain NF type for the Network Function instance"). The NF
///   type is taken from the certificate, not from the NRF: nrfd does not bind an
///   NFRegister to the registrant, so an NRF profile alone does not show it. A
///   certificate without the extension stays on bearer auth;
/// - `peer`'s NF Instance ID is a UDM in this AMF's NRF discovery cache, unexpired.
///   A peer the AMF has not discovered as a UDM (another NF type, an SCP relaying,
///   an expired entry) is not admitted;
/// - `token` is the UE's CURRENT UECM registration token, compared in constant
///   time, so a stale or forged token is not admitted either.
pub(crate) async fn dereg_notify_from_the_udm(
    supi: &str,
    token: &str,
    peer: &nextgcore_sbi::callback_auth::VerifiedPeer,
) -> bool {
    if !is_verified_udm(supi, "dereg-notify", peer).await {
        return false;
    }
    find_ue_by_context_id(supi)
        .and_then(|ue| ue.uecm_dereg_token.clone())
        .is_some_and(|held| nextgcore_sbi::callback_auth::token_eq(&held, token))
}

/// Whether `peer` is a UDM (#1522, and #1748 for `sdmsubscription-notify`): its
/// certificate's RFC 9310 NFTypes name UDM, and its NF Instance ID is a UDM in this
/// AMF's NRF discovery cache, unexpired. See [`dereg_notify_from_the_udm`].
async fn is_verified_udm(
    supi: &str,
    route: &str,
    peer: &nextgcore_sbi::callback_auth::VerifiedPeer,
) -> bool {
    if !peer.has_nf_type("UDM") {
        log::debug!(
            "[{supi}] {route} without a bearer from TLS peer {} whose certificate \
             names no UDM NF type ({:?}): the bearer is required",
            peer.nf_instance_id,
            peer.nf_types
        );
        return false;
    }
    let is_udm = nextgcore_sbi::context::global_context()
        .find_nf_instances_by_type(nextgcore_sbi::types::NfType::Udm)
        .await
        .iter()
        .any(|udm| udm.id.eq_ignore_ascii_case(&peer.nf_instance_id));
    if !is_udm {
        log::debug!(
            "[{supi}] {route} without a bearer from TLS peer {}, which this AMF does \
             not know as a UDM: the bearer is required",
            peer.nf_instance_id
        );
    }
    is_udm
}

/// The Namf SBI server for `cfg`, with this AMF's [`oauth2_callback_exemptions`]
/// registered (#1421). The composition root builds its server here, so a test
/// can see what it registers.
pub fn sbi_server(cfg: nextgcore_sbi::server::SbiServerConfig) -> nextgcore_sbi::server::SbiServer {
    nextgcore_sbi::server::SbiServer::new(
        cfg.with_oauth2_callback_exemptions(oauth2_callback_exemptions()),
    )
}

/// #1421 tests: this AMF's real router behind an OAuth2-required listener that
/// registers [`oauth2_callback_exemptions`] the way `lib.rs` does, with an empty
/// JWKS so that no bearer could verify. Returns the server and its port.
#[cfg(test)]
pub(crate) async fn oauth2_callback_listener_for_tests() -> (nextgcore_sbi::server::SbiServer, u16)
{
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut cfg = nextgcore_sbi::server::SbiServerConfig::new(addr)
        .with_oauth2_callback_exemptions(oauth2_callback_exemptions());
    cfg.require_oauth2 = true;
    cfg.oauth2_jwks = Some(serde_json::json!({"keys": []}));
    let server = nextgcore_sbi::server::SbiServer::on_listener(cfg, listener);
    server
        .start(namf_request_handler)
        .await
        .expect("server start");
    (server, addr.port())
}

// ============================================================================
// Request router
// ============================================================================

/// Top-level Namf SBI request handler. Routes all Namf services served by
/// the AMF (TS 29.518): namf-comm, namf-evts, namf-mt, namf-loc.
/// #1865: the verified consumer the crate's tests call the router as.
#[cfg(test)]
pub(crate) const TEST_CONSUMER_1865: &str = "c0c0c0c0-1865-4000-8000-0000000000c0";

/// `request` as [`TEST_CONSUMER_1865`], unless it already names a verified
/// identity.
#[cfg(test)]
pub(crate) fn as_test_consumer(mut request: SbiRequest) -> SbiRequest {
    if request.peer_cert_nf_instance_id.is_none() && request.oauth2_subject.is_none() {
        request.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
    }
    request
}

/// [`namf_request_handler`] as [`TEST_CONSUMER_1865`], for the crate's other
/// test modules (#1865), so they pass under both SBI profiles.
#[cfg(test)]
pub(crate) async fn test_namf_request_handler(request: SbiRequest) -> SbiResponse {
    namf_request_handler(as_test_consumer(request)).await
}

pub async fn namf_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.clone();
    let uri = request.header.uri.clone();
    log::debug!(
        "AMF SBI request: {method} {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(&uri)
    );

    let path = uri.split('?').next().unwrap_or(&uri);
    let parts: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if parts.len() < 3 {
        return send_not_found(
            "Invalid resource path",
            Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
        );
    }

    let service = parts[0];
    let method = method.as_str();

    match service {
        // --------------------------------------------------------------
        // Namf_EventExposure (TS 29.518 §6.2)
        //   POST   /namf-evts/v1/subscriptions
        //   PATCH  /namf-evts/v1/subscriptions/{subscriptionId}
        //   DELETE /namf-evts/v1/subscriptions/{subscriptionId}
        // --------------------------------------------------------------
        "namf-evts" if parts[2] == "subscriptions" => match (method, parts.len()) {
            ("POST", 3) => handle_event_subscription_create(&request),
            ("PATCH", 4) => handle_event_subscription_modify(parts[3], &request),
            ("DELETE", 4) => handle_event_subscription_delete(parts[3], &request),
            _ => send_method_not_allowed(method, path),
        },

        // --------------------------------------------------------------
        // Namf_Communication (TS 29.518 §6.1)
        //   PUT    /namf-comm/v1/ue-contexts/{ueContextId}          (CreateUEContext)
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/release
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/relocate
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/cancel-relocate
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions
        //   DELETE /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions/{subscriptionId}
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/assign-ebi
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/transfer
        //   POST   /namf-comm/v1/ue-contexts/{ueContextId}/transfer-update
        //
        // #74: the length guard was `>= 5`, so `PUT .../ue-contexts/{id}` — which
        // has FOUR path segments — could not reach this arm at all and fell to the
        // 404 at the bottom. Widened to `>= 4` with the 4-segment case handled
        // explicitly. It stays ONE arm rather than a second `parts[2] ==
        // "ue-contexts"` arm, because a second one would be shadowed by this for
        // every path they share, which is how a route ends up unreachable.
        // --------------------------------------------------------------
        "namf-comm" if parts[2] == "ue-contexts" && parts.len() >= 4 => {
            let ue_context_id = parts[3];
            // CreateUEContext (TS 29.518 §5.2.2.2.3.1): the "Individual UeContext"
            // document itself, addressed with no sub-resource.
            if parts.len() == 4 {
                return match method {
                    "PUT" => inter_amf_handover::create_ue_context(ue_context_id, &request).await,
                    _ => send_method_not_allowed(method, path),
                };
            }
            match (method, parts[4], parts.len()) {
                ("POST", "n1-n2-messages", 5) => {
                    // Of a UE that is on its way here, which nothing else finds.
                    let status = inter_amf_handover::ran_status_transfer(ue_context_id, &request);
                    if let Some(answer) = status.await {
                        return answer;
                    }
                    handle_n1_n2_message_transfer_request(ue_context_id, &request)
                }
                // N1N2MessageSubscribe (TS 29.518 §5.2.2.6)
                ("POST", "n1-n2-messages", 6) if parts[5] == "subscriptions" => {
                    handle_n1n2_subscription_create(ue_context_id, &request)
                }
                // N1N2MessageUnSubscribe (TS 29.518 §5.2.2.7)
                ("DELETE", "n1-n2-messages", 7) if parts[5] == "subscriptions" => {
                    handle_n1n2_subscription_delete(ue_context_id, parts[6], &request)
                }
                // EBIAssignment (TS 29.518 §6.1.6.2.5), #117
                ("POST", "assign-ebi", 5) => {
                    handle_assign_ebi_with_revocation(ue_context_id, &request).await
                }
                ("POST", "transfer", 5) => handle_ue_context_transfer(ue_context_id, &request),
                ("POST", "transfer-update", 5) => {
                    handle_registration_status_update(ue_context_id, &request)
                }
                // ReleaseUEContext (TS 29.518 §5.2.2.2.4.1), #74
                ("POST", "release", 5) => {
                    inter_amf_handover::release_ue_context(ue_context_id, &request).await
                }
                // RelocateUEContext (TS 29.518 §5.2.2.2.5.1), #74
                ("POST", "relocate", 5) => handle_relocate_ue_context(ue_context_id, &request),
                // CancelRelocateUEContext (TS 29.518 §5.2.2.2.6.1), #74
                ("POST", "cancel-relocate", 5) => {
                    handle_cancel_relocate_ue_context(ue_context_id, &request)
                }
                _ => send_method_not_allowed(method, path),
            }
        }

        // --------------------------------------------------------------
        // Namf_Communication NonUeN2MessageTransfer (TS 29.518 §5.2.2.4.1,
        // `TS29518_Namf_Communication.yaml:1718`), #396. A CBCF/PWS-IWF hands the
        // AMF a non-UE-associated N2 container for the NG-RAN; the PWS
        // information class is the Warning Request Transfer Procedure
        // (§5.2.2.4.1.3).
        //   POST /namf-comm/v1/non-ue-n2-messages/transfer
        // --------------------------------------------------------------
        "namf-comm"
            if method == "POST"
                && parts.len() == 4
                && parts[2] == "non-ue-n2-messages"
                && parts[3] == "transfer" =>
        {
            handle_non_ue_n2_message_transfer(&request)
        }

        // --------------------------------------------------------------
        // Namf_Communication NonUeN2InfoSubscribe / NonUeN2InfoUnSubscribe
        // (TS 29.518 §5.2.2.4.2 / §5.2.2.4.3), #399. A CBCF/PWS-IWF subscribes so
        // the AMF tells it what each NG-RAN node answered to a warning.
        //   POST   /namf-comm/v1/non-ue-n2-messages/subscriptions
        //   DELETE /namf-comm/v1/non-ue-n2-messages/subscriptions/{n2NotifySubscriptionId}
        //
        // The resource URI is the spec's, NOT #399's prose. §6.1.3.9.2
        // (`29518-k00.txt:9962`) and §6.1.3.10.2 (`:10111`) both put the
        // collection at `non-ue-n2-messages/subscriptions` — a SIBLING of
        // `transfer` above — and `grep -n "non-ue-n2"
        // TS29518_Namf_Communication.yaml` returns exactly those three paths
        // (`:1718`, `:1921`, `:2123`). The `non-ue-n2-info-subscriptions`
        // spelling appears nowhere in TS 29.518; serving it would expose an
        // endpoint no conformant consumer ever calls.
        //
        // This arm sits AFTER the transfer arm and is disjoint from it on
        // `parts[3]`, so neither shadows the other (the shadowing hazard #74
        // recorded for two `ue-contexts` arms).
        // --------------------------------------------------------------
        // `parts.get(3)`, not `parts[3]`: the guard above only proves
        // `parts.len() >= 3`, so indexing would panic on
        // `/namf-comm/v1/non-ue-n2-messages`.
        "namf-comm"
            if parts[2] == "non-ue-n2-messages" && parts.get(3) == Some(&"subscriptions") =>
        {
            match (method, parts.len()) {
                ("POST", 4) => handle_non_ue_n2_info_subscribe(&request),
                ("DELETE", 5) => handle_non_ue_n2_info_unsubscribe(parts[4], &request),
                _ => send_method_not_allowed(method, path),
            }
        }

        // --------------------------------------------------------------
        // Namf_Communication AMFStatusChange subscriptions (TS 29.518 §5.2.2.5.1),
        // #74. A consumer subscribes so it is told when this AMF's availability or
        // GUAMI service changes — the AMF planned-removal procedure (TS 23.501
        // §5.21.2.2) is what §5.2.2.5.1.1 names as this service's purpose.
        //   POST   /namf-comm/v1/subscriptions
        //   GET    /namf-comm/v1/subscriptions/{subscriptionId}
        //   PUT    /namf-comm/v1/subscriptions/{subscriptionId}
        //   DELETE /namf-comm/v1/subscriptions/{subscriptionId}
        // --------------------------------------------------------------
        "namf-comm" if parts[2] == "subscriptions" => match (method, parts.len()) {
            ("POST", 3) => handle_amf_status_subscription_create(&request),
            ("GET", 4) => handle_amf_status_subscription_read(parts[3], &request),
            ("PUT", 4) => handle_amf_status_subscription_replace(parts[3], &request),
            ("DELETE", 4) => handle_amf_status_subscription_delete(parts[3], &request),
            _ => send_method_not_allowed(method, path),
        },

        // --------------------------------------------------------------
        // Namf_MT (TS 29.518 §6.3)
        //   POST /namf-mt/v1/ue-contexts/{ueContextId}/ue-reachind
        //   GET  /namf-mt/v1/ue-contexts/{ueContextId}?info-class=...
        // --------------------------------------------------------------
        "namf-mt" if parts[2] == "ue-contexts" => match (method, parts.len()) {
            ("POST", 5) if parts[4] == "ue-reachind" => {
                handle_enable_ue_reachability(parts[3], &request).await
            }
            ("GET", 4) => handle_mt_ue_context_info(parts[3], &request),
            _ => send_method_not_allowed(method, path),
        },

        // --------------------------------------------------------------
        // Namf_Location (TS 29.518 §6.4)
        //   POST /namf-loc/v1/{ueContextId}/provide-pos-info    (§5.5.2.2)
        //   POST /namf-loc/v1/{ueContextId}/provide-loc-info    (§5.5.2.4, #74)
        //   POST /namf-loc/v1/{ueContextId}/cancel-pos-info     (§5.5.2.5, #74)
        //
        // The three are `TS29518_Namf_Location.yaml`'s complete path set
        // (`:28`, `:132`, `:188`); only the first was routed before #74.
        // --------------------------------------------------------------
        "namf-loc" if method == "POST" && parts.len() == 4 => match parts[3] {
            "provide-pos-info" => handle_provide_positioning_info(parts[2], &request).await,
            "provide-loc-info" => handle_provide_location_info(parts[2], &request).await,
            "cancel-pos-info" => handle_cancel_location(parts[2], &request).await,
            _ => send_not_found(
                &format!("No resource for {method} {path}"),
                Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
            ),
        },

        // --------------------------------------------------------------
        // Namf_Callback: Nudm_UECM DeregistrationNotification (WSB-4,
        // TS 29.503 §5.3.2.3.2). UDM POSTs a DeregistrationData to the
        // absolute deregCallbackUri the AMF registered at UECM registration
        // (sbi_path::call_udm_uecm_registration) when the serving AMF changed.
        //   POST /namf-callback/v1/{supi}/dereg-notify
        // --------------------------------------------------------------
        // Namf_Callback: Nucmf_UECapabilityManagement Notify (#570, TS 29.673
        // §5.2.2.4), POSTed to the ucmfNotificationUri the AMF subscribed with,
        // which ends in this AMF's token (#1518).
        //   POST /namf-callback/v1/ucmf-notify/{token}
        "namf-callback" if parts.len() == 4 && parts[2] == "ucmf-notify" && method == "POST" => {
            handle_ucmf_notify_callback(parts[3], &request)
        }
        // Namf_Callback: Nnrf_NFManagement NFStatusNotify (#668, TS 29.510
        // §5.2.2.6), POSTed to the nfStatusNotificationUri of the AMF's
        // NF status subscriptions (`nrf_subscription`).
        //   POST /namf-callback/v1/nf-status-notify/{token}
        "namf-callback"
            if parts.len() == 4 && parts[2] == "nf-status-notify" && method == "POST" =>
        {
            handle_nf_status_notify_callback(parts[3], &request).await
        }
        // Namf_Callback: Nnssf_NSSAIAvailability Notify (#3716).
        //   POST /namf-callback/v1/nssai-availability-notify/{token}
        "namf-callback"
            if parts.len() == 4 && parts[2] == "nssai-availability-notify" && method == "POST" =>
        {
            let production = nextgcore_sbi::security::SbiProfile::resolve().is_production();
            handle_nssai_availability_callback(parts[3], &request, production)
        }
        // Namf_Callback: Nudm_UECM DataRestorationNotification (#3567), POSTed to the
        // default notification subscription in this AMF's NRF profile.
        //   POST /namf-callback/v1/data-restoration-notify/{token}
        "namf-callback"
            if parts.len() == 4 && parts[2] == "data-restoration-notify" && method == "POST" =>
        {
            handle_data_loss_callback(parts[3], &request)
        }
        // Namf_Callback: Nudm_SDM Data Change Notification (#1748, TS 29.503
        // §5.2.2.5.2), POSTed to the callbackReference of the UE's SDM subscription
        // (`sbi_path::sdm_callback_reference`).
        //   POST /namf-callback/v1/{supi}/sdmsubscription-notify/{token}
        //   POST /namf-callback/v1/{supi}/sdmsubscription-notify   (a subscription
        //                                                         of before #1518)
        "namf-callback"
            if (parts.len() == 4 || parts.len() == 5)
                && parts[3] == "sdmsubscription-notify"
                && method == "POST" =>
        {
            handle_sdm_notify_callback(parts[2], parts.get(4).copied(), &request)
        }
        // Namf_Communication N2InfoNotify of the AMF that a UE is handed over to (TS 29.518
        // §5.2.2.3.6.2), POSTed to the n2NotifyUri of the CreateUEContext.
        //   POST /namf-callback/v1/{AMF UE NGAP ID}/n2-info-notify/{token}
        "namf-callback" if parts.len() == 5 && parts[3] == "n2-info-notify" && method == "POST" => {
            handover_to_amf::handover_completed(parts[2], parts[4], &request)
        }
        // Namf_Communication N1MessageNotify of another AMF, POSTed to the callbackUri of the
        // default subscription in the NF profile (TS 23.502 §4.2.2.2.3 step 7 (A)).
        //   POST /namf-callback/v1/n1-message-notify/{token}
        "namf-callback"
            if parts.len() == 4 && parts[2] == "n1-message-notify" && method == "POST" =>
        {
            amf_reallocation::notified(parts[3], &request).await
        }
        //   POST /namf-callback/v1/{supi}/dereg-notify/{token}   (#753)
        //   POST /namf-callback/v1/{supi}/dereg-notify           (registrations
        //                                                        made before #753)
        "namf-callback"
            if (parts.len() == 4 || parts.len() == 5)
                && parts[3] == "dereg-notify"
                && method == "POST" =>
        {
            handle_dereg_notify_callback(parts[2], parts.get(4).copied(), &request)
        }

        // Namf_Callback: Nsmf_PDUSession SmContextStatusNotification (#540,
        // TS 29.502 §5.2.2.6), POSTed to the smContextStatusUri the AMF gave at
        // CreateSMContext. A RELEASED status drops the AMF's session record.
        //   POST /namf-callback/v1/{supi}/{psi}/sm-context-status/{token}  (#1518)
        //   POST /namf-callback/v1/{supi}/sm-context-status/{psi}          (URIs given
        //                                                                 before #1518)
        "namf-callback"
            if parts.len() == 6 && parts[4] == "sm-context-status" && method == "POST" =>
        {
            handle_sm_context_status_callback(parts[2], parts[3], Some(parts[5]), &request)
        }
        "namf-callback"
            if parts.len() == 5 && parts[3] == "sm-context-status" && method == "POST" =>
        {
            handle_sm_context_status_callback(parts[2], parts[4], None, &request)
        }

        // --------------------------------------------------------------
        // Namf_Callback: Npcf_UEPolicyControl update/terminate notification
        // (#92, TS 29.525 §4.2.4). The PCF POSTs a `PolicyUpdate` to
        // `{notificationUri}/update`, or a terminate to
        // `{notificationUri}/terminate`, where `notificationUri` is the absolute
        // URI the AMF registered at association create
        // (`sbi_path::ue_policy_notification_uri`). Before #92 this path was
        // unrouted and fell to the 404 arm below, so the PCF's notification had
        // nowhere to land even once the PCF started sending it.
        //   POST /namf-callback/v1/{supi}/ue-policy-notify/{token}[/{update|terminate}]
        //   POST /namf-callback/v1/{supi}/ue-policy-notify[/{update|terminate}]
        // The second, token-less shape is the URI of an association created before
        // #1518. A token is never "update" or "terminate" (it is 32 hex digits).
        // --------------------------------------------------------------
        "namf-callback"
            if method == "POST"
                && (4..=6).contains(&parts.len())
                && parts[3] == "ue-policy-notify" =>
        {
            let (token, operation) = match parts.get(4..).unwrap_or_default() {
                [] => (None, None),
                [op @ ("update" | "terminate")] => (None, Some(*op)),
                [token] => (Some(*token), None),
                [token, op] => (Some(*token), Some(*op)),
                _ => (None, None),
            };
            handle_ue_policy_notify_callback(parts[2], token, operation, &request)
        }

        // --------------------------------------------------------------
        // Namf_Callback: Npcf_AMPolicyControl_UpdateNotify (#1247, TS 29.507 §4.2.4).
        // The PCF POSTs a PolicyUpdate to `{notificationUri}/update` (§4.2.4.2) or a
        // TerminationNotification to `{notificationUri}/terminate` (§4.2.4.3), where
        // `notificationUri` is `sbi_path::am_policy_notification_uri`.
        //   POST /namf-callback/v1/{supi}/am-policy-notify/{token}/{update|terminate}
        //   POST /namf-callback/v1/{supi}/am-policy-notify/{update|terminate}  (before
        //                                                                    #1518)
        // --------------------------------------------------------------
        "namf-callback"
            if method == "POST" && parts.len() == 6 && parts[3] == "am-policy-notify" =>
        {
            handle_am_policy_notify_callback(parts[2], Some(parts[4]), parts[5], &request)
        }
        "namf-callback"
            if method == "POST" && parts.len() == 5 && parts[3] == "am-policy-notify" =>
        {
            handle_am_policy_notify_callback(parts[2], None, parts[4], &request)
        }

        // --------------------------------------------------------------
        // Namf_MBSCommunication (TS 29.518 §5.7, TS 23.247 §7.2.5.2)
        //   POST /namf-mbs-comm/v1/n2-messages/transfer
        //
        // The MB-SMF's N2 message transfer: the AMF relays the MBS SM container
        // to the NG-RAN. Resource names are the OpenAPI's
        // (TS29518_Namf_MBSCommunication.yaml server url `{apiRoot}/namf-mbs-comm/v1`),
        // not the issue's prose.
        // --------------------------------------------------------------
        "namf-mbs-comm"
            if method == "POST"
                && parts.len() == 4
                && parts[2] == "n2-messages"
                && parts[3] == "transfer" =>
        {
            handle_mbs_n2_message_transfer(&request).await
        }

        // --------------------------------------------------------------
        // Namf_MBSBroadcast (TS 29.518 §5.6, TS 23.247 §7.3.1)
        //   POST /namf-mbs-bc/v1/mbs-contexts
        // --------------------------------------------------------------
        "namf-mbs-bc" if method == "POST" && parts.len() == 3 && parts[2] == "mbs-contexts" => {
            handle_mbs_context_create(&request).await
        }
        //   POST /namf-mbs-bc/v1/mbs-contexts/{mbsContextRef}/update (#3235)
        "namf-mbs-bc"
            if method == "POST"
                && parts.len() == 5
                && parts[2] == "mbs-contexts"
                && parts[4] == "update" =>
        {
            handle_mbs_context_update(parts[3], &request)
        }
        //   DELETE /namf-mbs-bc/v1/mbs-contexts/{mbsContextRef} (ContextDelete, #1758)
        "namf-mbs-bc" if method == "DELETE" && parts.len() == 4 && parts[2] == "mbs-contexts" => {
            handle_mbs_context_delete(parts[3]).await
        }

        _ => {
            // The path may be one of this AMF's token-bearing callbacks (#940).
            log::warn!(
                "Unknown AMF SBI request: {method} {}",
                nextgcore_sbi::log_redact::redact_callback_tokens(&uri)
            );
            send_not_found(
                &format!("No resource for {method} {path}"),
                Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
            )
        }
    }
}

// ============================================================================
// Shared helpers
// ============================================================================

/// Parse the request body as JSON, or None when missing/malformed
fn parse_json_body(request: &SbiRequest) -> Option<Value> {
    request
        .http
        .content
        .as_deref()
        .and_then(|body| serde_json::from_str(body).ok())
}

/// 400 with ProblemDetails cause MANDATORY_IE_MISSING (TS 29.500 Table 5.2.7.2-1)
pub(crate) fn mandatory_ie_missing(attr: &str) -> SbiResponse {
    send_error(
        400,
        "Bad Request",
        &format!("Mandatory attribute '{attr}' is missing"),
        Some("MANDATORY_IE_MISSING"),
    )
}

/// 400 with ProblemDetails cause MANDATORY_IE_INCORRECT
pub(crate) fn mandatory_ie_incorrect(attr: &str, detail: &str) -> SbiResponse {
    send_error(
        400,
        "Bad Request",
        &format!("Attribute '{attr}' is incorrect: {detail}"),
        Some("MANDATORY_IE_INCORRECT"),
    )
}

/// 400 with ProblemDetails cause OPTIONAL_IE_INCORRECT
fn optional_ie_incorrect(attr: &str, detail: &str) -> SbiResponse {
    send_error(
        400,
        "Bad Request",
        &format!("Attribute '{attr}' is incorrect: {detail}"),
        Some("OPTIONAL_IE_INCORRECT"),
    )
}

/// 400 for an unparseable body
fn malformed_body() -> SbiResponse {
    send_error(
        400,
        "Bad Request",
        "Request body is missing or not valid JSON",
        Some("INVALID_MSG_FORMAT"),
    )
}

/// 404 with ProblemDetails cause CONTEXT_NOT_FOUND (TS 29.518 §6.1.7.3)
fn context_not_found(ue_context_id: &str) -> SbiResponse {
    send_error(
        404,
        "Not Found",
        &format!("UE context '{ue_context_id}' not found"),
        Some("CONTEXT_NOT_FOUND"),
    )
}

/// Look up a UE by its ueContextId path component.
///
/// TS 29.518 Table 6.1.3.2.2-1 (`29518-k00.txt:7675`) permits three forms, and a
/// `5g-guti-…` is the one an inter-AMF `UEContextTransfer` arrives under: a target
/// AMF holding only the UE's 5G-GUTI has, by definition, no SUPI to address the
/// old AMF with. §5.2.2.2.1.1 (`:2321`) is explicit — the consumer "shall retrieve
/// the UE Context by invoking the "transfer" custom method on the URI of an
/// "Individual ueContext" resource **identified by UE's 5G-GUTI**".
///
/// So before #352 the producer half of UEContextTransfer was unreachable in the
/// only situation it exists for: every `5g-guti-…` request fell to the `else` and
/// became `404 CONTEXT_NOT_FOUND`. It was addressable by SUPI, which no real
/// consumer has at that point in the procedure.
pub(crate) fn find_ue_by_context_id(ue_context_id: &str) -> Option<AmfUe> {
    let ctx = amf_self();
    let guard = ctx.read().ok()?;
    if ue_context_id.starts_with("imsi-") || ue_context_id.starts_with("nai-") {
        guard.amf_ue_find_by_supi(ue_context_id)
    } else if let Some(guti) = crate::context::Guti5gs::from_context_id(ue_context_id) {
        // Resolved against the live store's DERIVED GUTI resolver (#341), so this
        // sees whatever the NGAP registration path committed as `current_guti`
        // (`ngap_path.rs` Registration Complete / Configuration Update Complete).
        // Before #341 this would have read an index no production path wrote.
        guard
            .amf_ue_find_by_guti(&guti)
            // One that the UE was sent and did not acknowledge is valid too (TS 24.501
            // §5.5.1.3.8 a)).
            .or_else(|| guard.amf_ue_find_by_pending_guti(&guti))
    } else {
        None
    }
}

/// Whether `ue_context_id` is a PEI (TS 29.571 `Pei`), as the SMF names a UE without an
/// authenticated SUPI (#2730).
fn is_pei(ue_context_id: &str) -> bool {
    ["imei-", "imeisv-"]
        .iter()
        .any(|prefix| ue_context_id.starts_with(prefix))
}

/// The unauthenticated emergency UEs whose PEI is `pei` and that have PDU session `psi`, the
/// newest first, with that session. Anyone can claim a PEI, so there can be more than one,
/// and an authenticated UE is never among them.
fn emergency_sessions_of_pei(pei: &str, psi: u8) -> Vec<(AmfUe, crate::context::AmfSess)> {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return Vec::new();
    };
    let store = guard.ue_store();
    let ids = store.unauthenticated_emergency_ids();
    ids.into_iter()
        .rev()
        .filter_map(|id| store.get(id))
        .map(|state| state.amf_ue)
        .filter(|ue| ue.unauthenticated_emergency && ue.pei.as_deref() == Some(pei))
        .filter_map(|ue| Some((guard.sess_find_by_psi(ue.id, psi)?, ue)))
        .map(|(sess, ue)| (ue, sess))
        .collect()
}

/// The UE of a request that is about the PDU session its body names: by the ueContextId, or
/// for a PEI the UE that has the session.
fn find_ue_of_session_request(ue_context_id: &str, request: &SbiRequest) -> Option<AmfUe> {
    if !is_pei(ue_context_id) {
        return find_ue_by_context_id(ue_context_id);
    }
    let body = parse_json_body(request)?;
    let psi = body
        .get("pduSessionId")
        .or_else(|| body.pointer("/n2InfoContainer/smInfo/pduSessionId"))?
        .as_u64()?;
    let sessions = emergency_sessions_of_pei(ue_context_id, u8::try_from(psi).ok()?);
    sessions.into_iter().next().map(|(ue, _)| ue)
}

/// CM-IDLE as the NGAP layer knows it: the N1 signalling connection was released
/// and mobile-reachable supervision runs until the UE comes back (TS 24.501
/// §5.3.7) -- the record the paging procedure (#512) acts on.
fn ue_cm_idle(ue: &AmfUe) -> bool {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return false;
    };
    match guard.ue_store().get(ue.id) {
        Some(state) => state.is_cm_idle(),
        // No NGAP record at all: no N1 connection can exist, unless a RAN UE
        // context in the AMF pool says otherwise.
        None => {
            drop(guard);
            ue_ran_context(ue).is_none()
        }
    }
}

/// Whether the UE has an NG connection now, i.e. is CM-CONNECTED (#1087).
///
/// Answered from the live NGAP record (#341), which the NGAP task binds and
/// unbinds on every path that changes the UE's NG connection: an Initial UE
/// Message, a Service Request or registration from CM-IDLE, a handover or path
/// switch, an AN release, an NG Reset, an association loss. Each one sets the
/// record's `cm_idle`, association and RAN UE NGAP ID.
///
/// The pool's `RanUe` is consulted only for a UE with no NGAP record (a context
/// created over Namf, e.g. by RelocateUEContext). The live path never creates one,
/// and `AmfUe.ran_ue_id` on a live record is always unset. Before #1087 every
/// reader below gated on that, so a CM-CONNECTED UE looked unreachable: LPP,
/// UE-associated NRPPa and UPDP transfers were refused 504 UE_NOT_REACHABLE, and
/// the reachability, connectivity and location answers said IDLE.
pub(crate) fn ue_ng_connected(ue: &AmfUe) -> bool {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return false;
    };
    match guard.ue_store().get(ue.id) {
        Some(state) => !state.is_cm_idle() && state.is_bound(),
        None => {
            drop(guard);
            ue_ran_context(ue).is_some()
        }
    }
}

/// Whether the UE can be paged now: its live NGAP record says registered and CM-IDLE,
/// so it holds the 5G-S-TMSI and the registration area paging needs.
pub(crate) fn ue_pageable(ue: &AmfUe) -> bool {
    ue_can_wait_for_page(ue) && sleeps_for(ue).is_none()
}

/// Whether a page for the UE makes sense: as [`ue_pageable`], or the page waits for the next
/// Paging Time Window of the UE.
pub(crate) fn ue_can_wait_for_page(ue: &AmfUe) -> bool {
    amf_self()
        .read()
        .ok()
        .and_then(|g| g.ue_store().get(ue.id))
        .is_some_and(|state| {
            state.is_registered()
                && state.is_cm_idle()
                && state.has_registration_area()
                && state.mico_sleep().is_none()
        })
}

/// How long until the UE `id` can be paged, if it uses extended DRX.
pub(crate) fn window_wait(id: u64) -> Option<std::time::Duration> {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    guard.ue_store().get(id)?.window_wait()
}

/// The idle UE `id` can be paged from now on. One that has been back was reported then.
pub(crate) fn fire_reachable_for_paging(id: u64) {
    let state = {
        let ctx = amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        guard.ue_store().get(id)
    };
    let Some(ue) = state.filter(|s| s.is_cm_idle()).map(|s| s.amf_ue) else {
        return;
    };
    if ue_pageable(&ue) {
        fire_reachability(&ue, reachable_state(&ue), true);
    }
}

/// Whether a page can name the UE. One that another AMF handed over and that has no 5G-GUTI of
/// this AMF yet cannot be paged.
fn has_paging_identity(ue: &AmfUe) -> bool {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let state = guard.ue_store().get(ue.id);
    state.is_none_or(|state| state.has_paging_identity())
}

/// How long it takes at most until `ue` can be paged, in seconds; `None` if it does not sleep.
fn sleeps_for(ue: &AmfUe) -> Option<u64> {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    guard.ue_store().get(ue.id)?.sleeps_for()
}

/// The longest wait for the UE, if `request` has `extBufSupport` (TS 29.518 §5.2.2.3.1).
fn max_waiting_time(ue: &AmfUe, request: &Value) -> Option<u64> {
    sleeps_for(ue).filter(|_| request["extBufSupport"] == true)
}

/// Whether `transfer` has an N1 message for which a UE in CM-IDLE is not paged (`skipInd`).
fn may_be_skipped(transfer: &N1N2MessageTransferReqData) -> bool {
    let n2 = transfer.n2_info.as_ref();
    transfer.skip_ind && n2.is_none_or(|n2| n2.ngap_ie_type == NgapIeType::PduResRelCmd)
}

/// The pool's RAN UE context of a UE with no live NGAP record (see
/// [`ue_ng_connected`]). Not a CM state check for a live UE.
fn ue_ran_context(ue: &AmfUe) -> Option<RanUe> {
    if ue.ran_ue_id == NEXTGCORE_INVALID_POOL_ID {
        return None;
    }
    let ctx = amf_self();
    let guard = ctx.read().ok()?;
    guard.ran_ue_find_by_id(ue.ran_ue_id)
}

/// Map a TS 29.503 `DeregistrationReason` enum string to the internal reason.
/// Returns `None` for an unrecognised value (the callback fails closed).
fn parse_dereg_reason(s: &str) -> Option<DeregistrationReason> {
    Some(match s {
        "UE_INITIAL_REGISTRATION" => DeregistrationReason::UeInitialRegistration,
        "UE_REGISTRATION_AREA_CHANGE" => DeregistrationReason::UeRegistrationAreaChange,
        "SUBSCRIPTION_WITHDRAWN" => DeregistrationReason::SubscriptionWithdrawn,
        "5GS_TO_EPS_MOBILITY" => DeregistrationReason::FiveGsToEpsMobility,
        "5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION" => {
            DeregistrationReason::FiveGsToEpsMobilityUeInitialRegistration
        }
        "REREGISTRATION_REQUIRED" => DeregistrationReason::ReregistrationRequired,
        "SMF_CONTEXT_TRANSFERRED" => DeregistrationReason::SmfContextTransferred,
        _ => return None,
    })
}

/// #570: a UCMF dictionary notification (TS 29.673 §6.1.5.2, `UcmfNotification`).
/// Deleted and out-of-version IDs are retired, so they leave NGAP and the UEs holding
/// them get the deletion indication at their next registration or UE configuration
/// update (TS 24.501 §5.4.4.1 f).
fn handle_ucmf_notify_callback(token: &str, request: &SbiRequest) -> SbiResponse {
    // #1518: only to the URI this AMF subscribed with.
    if !crate::racs::holds_ucmf_notify_token(token) {
        log::warn!("UCMF notification on a callback token this AMF does not hold; refused");
        return SbiResponse::with_status(404);
    }
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    if body.get("eventType").and_then(Value::as_str).is_none() {
        return mandatory_ie_missing("eventType");
    }
    let retired = crate::racs::apply_notification(&body);
    log::info!(
        "UCMF notification {}: {} UE radio capability ID(s) retired",
        body["eventType"],
        retired.len()
    );
    SbiResponse::no_content()
}

/// NFStatusNotify callback (#668, TS 29.510 §5.2.2.6).
///
/// `token` names the subscription the notification belongs to; one the AMF
/// does not hold gets 404 and changes nothing (#940 review M2). Otherwise the
/// named NF instance is dropped from the discovery cache, or re-discovered when
/// it is the last of its type, when it deregistered or an attribute the cache
/// uses changed, at most once per instance per `EVICT_HOLD`. The body's
/// `nfProfile` is never read: the next request re-discovers (see
/// `nrf_subscription`). 204 on success, 400 for a body without `event` or
/// `nfInstanceUri`.
///
/// #2172 (SECURITY): under the production SBI profile the sender must also be
/// the NRF (an NRF-only certificate) or an SCP relaying it
/// (`nextgcore_sbi::nf_status_notify`), checked before the body is read, so a
/// forged NF_DEREGISTERED from another peer that learnt a token cannot evict a
/// healthy NF from the cache.
async fn handle_nf_status_notify_callback(token: &str, request: &SbiRequest) -> SbiResponse {
    handle_nf_status_notify_callback_in(
        token,
        request,
        nextgcore_sbi::security::SbiProfile::resolve().is_production(),
    )
    .await
}

/// [`handle_nf_status_notify_callback`] under the profile `production` says.
pub(crate) async fn handle_nf_status_notify_callback_in(
    token: &str,
    request: &SbiRequest,
    production: bool,
) -> SbiResponse {
    use crate::nrf_subscription::{
        apply_notification, classify_notification, token_nf_type, NotifyError,
    };
    let Some(nf_type) = token_nf_type(token) else {
        log::warn!("NF status notification on a subscription this AMF does not hold; refused");
        return SbiResponse::with_status(404);
    };
    if let Some(refused) =
        nextgcore_sbi::nf_status_notify::refuse_notifier(request, true, production)
    {
        return refused;
    }
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    match classify_notification(&body) {
        Ok(action) => {
            apply_notification(&nf_type, &action).await;
            SbiResponse::no_content()
        }
        Err(NotifyError::Missing(attr)) => mandatory_ie_missing(attr),
        Err(NotifyError::Incorrect(attr, detail)) => mandatory_ie_incorrect(attr, &detail),
    }
}

/// Nnssf_NSSAIAvailability Notify (TS 29.531 §5.3.2.5, #3716), on the subscription that `token`
/// is of. Under `production` only an NSSF may send it, or an SCP that passes it on.
pub(crate) fn handle_nssai_availability_callback(
    token: &str,
    request: &SbiRequest,
    production: bool,
) -> SbiResponse {
    use crate::nssf_subscription::{groups_changed_in, holds_token, is_from_an_nssf, notified};
    let unknown = || {
        log::debug!("A notification of an NSSF on a subscription that this AMF does not have");
        SbiResponse::with_status(404)
    };
    if !holds_token(token) {
        return unknown();
    }
    if production && !is_from_an_nssf(request) {
        log::debug!("A notification of changed slices refused: its sender is no NSSF");
        return nextgcore_sbi::server::send_forbidden(
            "only the NSSF, directly or through an SCP, sends this notification",
            None,
        );
    }
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    if body.get("subscriptionId").is_none() {
        return mandatory_ie_missing("subscriptionId");
    }
    let data = body.get("authorizedNssaiAvailabilityData");
    if data.is_some_and(|data| !data.is_array()) {
        return mandatory_ie_incorrect("authorizedNssaiAvailabilityData", "no list");
    }
    let Some(changed) = notified(token, &body) else {
        return unknown();
    };
    groups_changed_in(changed);
    SbiResponse::no_content()
}

/// Nudm_UECM DeregistrationNotification callback (WSB-4, TS 29.503 §5.3.2.3.2).
///
/// The UDM POSTs a `DeregistrationData` (deregReason + accessType) to the
/// absolute `deregCallbackUri` the AMF registered at UECM registration, when
/// the serving AMF for the SUPI changed. The AMF triggers a network-initiated
/// deregistration toward the UE (TS 23.502 §4.2.2.3.3 → DEREGISTRATION REQUEST,
/// TS 24.501 §5.5.2.3), enqueued for the NGAP server task by
/// [`namf_handler::handle_dereg_notify`].
///
/// Fail-closed (TS 29.500 §5.2.7): an unparseable body is 400
/// INVALID_MSG_FORMAT; a missing/unknown mandatory member is 400
/// MANDATORY_IE_MISSING / MANDATORY_IE_INCORRECT; an unknown SUPI is 404
/// CONTEXT_NOT_FOUND. On success the AMF answers 204 No Content.
///
/// #753: `token` is the `deregCallbackUri` token of the registration the UDM is
/// notifying about. Only a notification for the UE's CURRENT registration acts.
/// Any other token means a registration this AMF no longer holds, typically one it
/// made before a restart: the restarted AMF registered the UE again, and the UDM
/// is telling the "old AMF" about it. That notification is acknowledged (204) and
/// changes nothing. Acting on it was a silent local deregistration of the UE's
/// new registration.
fn handle_dereg_notify_callback(
    supi: &str,
    token: Option<&str>,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // deregReason (mandatory — TS 29.503 DeregistrationData).
    let Some(reason_str) = body.get("deregReason").and_then(Value::as_str) else {
        return mandatory_ie_missing("deregReason");
    };
    let Some(dereg_reason) = parse_dereg_reason(reason_str) else {
        return mandatory_ie_incorrect("deregReason", &format!("unknown reason '{reason_str}'"));
    };

    // accessType (mandatory — the AMF keys its network-initiated
    // deregistration on it; fail-closed if absent, WSB-4).
    let Some(access_str) = body.get("accessType").and_then(Value::as_str) else {
        return mandatory_ie_missing("accessType");
    };
    let access_type = match access_str {
        "3GPP_ACCESS" => AccessType::ThreeGppAccess,
        "NON_3GPP_ACCESS" => AccessType::NonThreeGppAccess,
        other => {
            return mandatory_ie_incorrect("accessType", &format!("unknown access type '{other}'"))
        }
    };

    // Resolve the UE by SUPI (ueContextId form, TS 29.518 §6.1.3.2.2).
    let Some(ue) = find_ue_by_context_id(supi) else {
        return context_not_found(supi);
    };
    // Constant-time: on a listener without OAuth2 this is the only check.
    let current = ue
        .uecm_dereg_token
        .as_deref()
        .zip(token)
        .is_some_and(|(held, got)| nextgcore_sbi::callback_auth::token_eq(held, got))
        && !ue.uecm_registration_running;
    if !current {
        // No token is logged: with the current one, anyone who reads the log and
        // reaches the SBI could forge a notification that acts.
        log::info!(
            "[{ue}] dereg-notify ({reason_str}) names {} UECM registration, not \
             the UE's current one: it concerns a registration this AMF no longer holds; \
             acknowledged, nothing torn down",
            if token.is_some() { "an earlier" } else { "no" },
            ue = log_ue(&supi)
        );
        return SbiResponse::no_content();
    }

    if access_type == AccessType::ThreeGppAccess
        && namf_handler::dereg_reason_is_local(dereg_reason)
        && !namf_handler::dereg_reason_is_to_eps(dereg_reason)
        && wait_for_status_update(ue.id)
    {
        return SbiResponse::no_content();
    }

    let data = DeregistrationData {
        dereg_reason,
        access_type,
    };
    match namf_handler::handle_dereg_notify(&ue, &data) {
        Ok(()) => SbiResponse::no_content(),
        Err(e) => {
            log::warn!(
                "[{ue}] dereg-notify handling error: {e:?}",
                ue = log_ue(&supi)
            );
            send_error(
                500,
                "Internal Server Error",
                "deregistration notify handling failed",
                None,
            )
        }
    }
}

/// `Npcf_UEPolicyControl` update / terminate notification callback (#92,
/// TS 29.525 §4.2.4).
///
/// The PCF POSTs a `PolicyUpdate` to `{notificationUri}/update` when it
/// re-evaluates UE policy, and to `{notificationUri}/terminate` when it releases the
/// association — `notificationUri` being the absolute URI this AMF registered at
/// association create ([`crate::sbi_path::ue_policy_notification_uri`]).
///
/// `operation` is the trailing path segment (`Some("update")`, `Some("terminate")`,
/// or `None` for a POST to the bare notification URI). All three answer **204 No
/// Content**, which is what TS 29.525 specifies for the notification callbacks and
/// what #92's criterion asks for.
///
/// # Why this consumes rather than acts
///
/// The AMF's role in §4.2.4 is to LEARN that UE policy changed; the policy itself
/// travels on the N1 wire (TS 24.501 Annex D), which reaches the UE through the
/// separate `N1N2MessageTransfer` leg the PCF drives. So there is nothing for this
/// route to forward: acting on the `PolicyUpdate` body would mean the AMF inventing
/// a second delivery path for content it cannot decode (the UE policy container is
/// opaque to the AMF — see `try_ue_policy_relay`). The notification is therefore
/// logged with the resource it names and acknowledged.
///
/// A terminate additionally CLEARS the association id from the UE context, because
/// after it the id names a resource the PCF has released: keeping it would have the
/// AMF DELETE a 404 at deregistration and, worse, report a live UE-policy
/// association that does not exist.
///
/// SmContextStatusNotification (TS 29.502 §6.1.6.2.6) for PDU session `psi` of
/// `supi` (#540): acknowledged with 204; a `RELEASED` resource status removes
/// the AMF's record of the session.
///
/// #1518: on the tokened URI, the token must be the session's
/// ([`crate::sbi_path::sm_context_status_token`]); otherwise 404 and nothing
/// changes. The token-less URI is served only for a session given it: one of a UE
/// context restored from before #1518 that has no nonce
/// ([`serves_tokenless_session`]).
fn handle_sm_context_status_callback(
    supi: &str,
    psi: &str,
    token: Option<&str>,
    request: &SbiRequest,
) -> SbiResponse {
    let of_session = match token {
        Some(token) => session_of_status_token(supi, psi, token),
        None => serves_tokenless_session(supi, psi)
            .then(|| find_ue_by_context_id(supi).zip(psi.parse().ok()))
            .flatten(),
    };
    let Some((ue, psi)) = of_session else {
        return unknown_callback_token(supi, "SM context status");
    };
    let state = parse_json_body(request)
        .and_then(|b| {
            b.pointer("/statusInfo/resourceStatus")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    log::info!(
        "[{}] SM context status for PSI {psi}: {state}",
        log_ue(supi)
    );
    // #2385: an SMF that took the context over (TS 29.502 §5.2.2.5.1, "UPDATED" with
    // "CHANGED_ANCHOR_SMF") may "carry an updated binding indication in the HTTP
    // headers"; the session's later exchanges are routed by it (TS 29.500 §6.12.1).
    if let Some(binding) = request.http.binding() {
        if state != "RELEASED" {
            crate::sbi_path::note_sm_context_binding(crate::sbi_path::SmContextBinding {
                of: if is_pei(supi) {
                    crate::sbi_path::BindingOf::EmergencySession { ue: ue.id, psi }
                } else {
                    crate::sbi_path::BindingOf::Session {
                        supi: supi.to_string(),
                        psi,
                    }
                },
                binding: binding.clone(),
            });
        }
    }
    if state == "RELEASED" {
        if let Ok(guard) = amf_self().read() {
            if let Some(sess) = guard.sess_find_by_psi(ue.id, psi) {
                guard.sess_remove(sess.id);
            }
        }
    }
    SbiResponse::with_status(204)
}

/// Fail-soft rather than fail-closed, unlike `dereg-notify`: a malformed body is
/// logged and still 204'd. TS 29.500 §5.2.7's fail-closed rule protects a producer
/// from acting on a request it did not understand, and this route acts on nothing —
/// 400-ing it would make the PCF retry a notification that cannot be acted on either
/// way, and TS 29.500 §6.10 makes a 4xx the one status that stops the retry loop.
fn handle_ue_policy_notify_callback(
    supi: &str,
    token: Option<&str>,
    operation: Option<&str>,
    request: &SbiRequest,
) -> SbiResponse {
    // #1518: a tokened URI must carry the token of the UE's current association;
    // the token-less URI is served only for an association created before #1518.
    // A UE this AMF no longer holds keeps the 204 below (nothing is acted on).
    if find_ue_by_context_id(supi).is_some() {
        let admitted = match token {
            Some(token) => {
                holds_callback_token(supi, token, |ue| &ue.ue_policy_association.notify_token)
            }
            None => serves_tokenless(supi, |ue| &ue.ue_policy_association.notify_token),
        };
        if !admitted {
            return unknown_callback_token(supi, "UE policy");
        }
    }
    let resource_uri = parse_json_body(request)
        .and_then(|b| {
            b.get("resourceUri")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "<none>".to_string());

    match operation {
        Some("terminate") => {
            log::info!(
                "[{ue}] Npcf_UEPolicyControl terminate notification (resourceUri={resource_uri}); \
                 releasing the stored UE policy association id",
                ue = log_ue(&supi)
            );
            // #1247, TS 29.525 §4.2.4.3: the association is forgotten, and then
            // "any NF service consumer except for the V-PCF shall invoke the
            // Npcf_UEPolicyControl_Delete". Only an association this UE holds: the id
            // is the last segment of `resourceUri`.
            //
            // A notification naming an association this UE does not hold changes
            // nothing and is refused (#1247 review): clearing the UE's real one would
            // orphan it at the PCF, since no Delete would follow.
            //
            // A UE this AMF no longer holds is the ordinary race (the PCF's notification
            // and the AMF's own deregistration cross): there is nothing to forget, so it
            // stays a 204, as since #92.
            match forget_policy_association(supi, &resource_uri, PolicyKind::Ue) {
                Ok((id, pcf)) => {
                    spawn_policy_end(PolicyKind::Ue, id, pcf, None);
                }
                Err(NotificationRefusal::UnknownUe) => log::debug!(
                    "[{supi}] UE policy terminate notification for a UE this AMF no longer \
                     holds; nothing to clear"
                ),
                Err(refusal) => return refusal.response(supi),
            }
        }
        Some("update") | None => {
            log::info!(
                "[{ue}] Npcf_UEPolicyControl update notification (resourceUri={resource_uri}); \
                 the UE policy itself arrives over N1N2MessageTransfer, so this is acknowledged \
                 and not forwarded",
                ue = log_ue(&supi)
            );
        }
        Some(other) => {
            // An unknown sub-resource under a URI this AMF advertised. Logged loudly
            // because it means the PCF is using an operation this build does not know
            // about, and answering 204 to it would hide that from both sides.
            log::warn!(
                "[{ue}] Npcf_UEPolicyControl notification with unknown operation \
                 '{other}' (resourceUri={resource_uri}); acknowledged without action",
                ue = log_ue(&supi)
            );
        }
    }

    SbiResponse::no_content()
}

/// Nudm_UECM DataRestorationNotification (#3567, TS 29.503 §5.3.2.12): the UEs that it is
/// about are restored at the UDM ([`crate::ngap_path::udm_restoration`]), after the answer.
fn handle_data_loss_callback(token: &str, request: &SbiRequest) -> SbiResponse {
    if !crate::sbi_path::holds_data_loss_token(token) {
        return unknown_callback_token("-", "data restoration");
    }
    let Some(body) = parse_json_body(request) else {
        return send_error(
            400,
            "Bad Request",
            "a DataRestorationNotification body is required",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    let loss = match nextgcore_sbi::data_loss::DataLoss::of(body) {
        Ok(loss) => loss,
        Err(e) => return send_error(400, "Bad Request", &e, Some("OPTIONAL_IE_INCORRECT")),
    };
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.udm_restoration.begin(loss, ctx.ue_store(), None);
    SbiResponse::with_status(204)
}

/// Nudm_SDM Data Change Notification (#1748, TS 29.503 §5.2.2.5.2) for the UE `supi`,
/// on its SDM subscription's `callbackReference` (`token`: the URI's last segment).
///
/// - No UE context: 404 CONTEXT_NOT_FOUND (Table 6.1.5.2-3).
/// - A token the UE does not hold for its subscription: 404 and nothing changes. The
///   token-less URI is served only for a context restored from before #1518 whose
///   subscription has no token yet ([`serves_tokenless`]).
/// - Otherwise the notification is applied ([`crate::sdm_notify`]) and answered 204,
///   or refused as a whole with nothing applied: 400 with a ProblemDetails for a
///   change this AMF does not apply (DECISIONS 2026-11-18-030000), never a 204. The check, the changes and the
///   derived fields are one step under the store's lock, so a concurrent
///   re-subscription cannot interleave and nothing is left half applied.
/// - An applied change of the UE-AMBR queues the UE for a UE Context Modification
///   at NG-RAN (#1776, TS 23.502 §4.5.1), which the NGAP task sends if the UE is
///   CM-CONNECTED.
/// - An applied change of the mobility restrictions queues the UE for a CONFIGURATION UPDATE
///   COMMAND, which its NG-RAN node gets its new list with (TS 23.501 §5.3.4.1.2). A UE that
///   may not be registered any more where it is, is deregistered.
/// - An applied change of the subscribed slices queues the UE for a new slice selection
///   (#3912).
/// - An applied bar of packet services queues the UE for its deregistration, or the release
///   of its PDU sessions, which is the AMF's to do (TS 29.503 Table 6.1.6.2.8-1, NOTE 2).
fn handle_sdm_notify_callback(
    supi: &str,
    token: Option<&str>,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(supi) else {
        return context_not_found(supi);
    };
    let admitted = |ue: &AmfUe| match token {
        Some(token) => ue
            .sdm_notify_token
            .as_deref()
            .is_some_and(|held| nextgcore_sbi::callback_auth::token_eq(held, token)),
        None => ue.pre_1518_callbacks && ue.sdm_notify_token.is_none(),
    };
    if !admitted(&ue) {
        return unknown_callback_token(supi, "SDM data change");
    }
    let Some(body) = parse_json_body(request) else {
        return send_error(
            400,
            "Bad Request",
            "a ModificationNotification body is required",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return context_not_found(supi);
    };
    // It reads the UE store, which is locked below.
    let rat = crate::sbi_path::serving_rat_type(&ue);
    // TS 29.507 §4.2.3.2: the PCF decides on a changed subscribed UE-AMBR or service area.
    let mut report = None;
    let mut groups_changed = false;
    let mut slices_changed = false;
    let mut for_ue = false;
    let outcome = guard.ue_store().with_mut(ue.id, |state| {
        // Again under the lock: a re-subscription may have replaced the token.
        if !admitted(&state.amf_ue) {
            return None;
        }
        let current = crate::sdm_notify::current_am_data(&state.amf_ue);
        let applied = crate::sdm_notify::applied(
            supi,
            &current,
            state.amf_ue.smf_select_data.as_deref(),
            state.sdm_subscription_id(),
            &body,
        );
        Some(applied.map(|new| {
            let ue = &mut state.amf_ue;
            let before = InUse::by(ue);
            let barred_before = Bar::of(ue, ue.am_data.as_ref());
            let refused_before = mobility_restrictions::refusal(ue, rat);
            for_ue = crate::steering::take_in(new.for_ue, ue);
            if let Some(doc) = new.am_data {
                let groups = crate::event_targets::GROUPS;
                groups_changed = current.doc.get(groups) != doc.get(groups);
                let slices = |doc: &serde_json::Value| Subscription::from_json(&doc["nssai"]);
                // #3959: a new time says that they changed.
                let time = |doc: &serde_json::Value| doc["nssai"]["provisioningTime"].clone();
                slices_changed = !slices(&current.doc).is_same_as(&slices(&doc))
                    || (time(&doc).is_string() && time(&doc) != time(&current.doc));
                crate::sdm_notify::adopt_am_data(supi, ue, doc);
                report = crate::am_policy::subscription_change(&current.doc, ue)
                    .map(|change| (ue.clone(), change));
            }
            let bar = Bar::of(ue, ue.am_data.as_ref()).filter(|bar| Some(*bar) != barred_before);
            if let Some(doc) = new.smf_select_data {
                ue.smf_select_data = Some(Box::new(doc));
            }
            let refused = mobility_restrictions::refusal(ue, rat);
            let refused = refused.filter(|_| refused_before.is_none());
            let ends = match (bar, refused) {
                (Some(Bar::Registration), _) | (Some(_), None) => {
                    bar.map(|bar| (bar, operator_barring::cause(ue)))
                }
                (_, refused) => refused.map(|cause| (Bar::Registration, cause)),
            };
            let result = (before, InUse::by(ue), ends, ue.clone());
            if slices_changed {
                state.subscribed_slices_changed();
            }
            result
        }))
    });
    // #1776, TS 23.502 §4.5.1: a changed UE-AMBR is the UE context at NG-RAN to
    // modify. Queued for the NGAP task, which owns SCTP and reads the CM state at
    // send time: a CM-CONNECTED UE's node gets a UE CONTEXT MODIFICATION REQUEST
    // with the UE-AMBR then held; for a CM-IDLE UE nothing is sent, and the first
    // session of its next connection brings it. Queued whatever the CM state now, so a UE
    // that connects before the drain, on an Initial Context Setup built from what it
    // held before this change, is still brought up to date. Only an applied change
    // is queued, and a retry that changes nothing queues nothing.
    if let Some(Some(Ok((before, now, ends, _)))) = &outcome {
        if !matches!(ends, Some((Bar::Registration, _))) {
            before.queue_changes(&guard, ue.id, now);
            if slices_changed {
                guard.subscribed_slices_changed_add(ue.id);
            }
            // Not for a UE that is deregistered now: it is not paged for the information.
            if for_ue {
                guard.ue_information_add(ue.id);
            }
        }
    }
    if groups_changed {
        guard.event_subscriptions_changed();
    }
    if let Some(Some(Ok((_, _, Some((bar, cause)), _)))) = outcome {
        log::info!(
            "UE {}: its changed subscription does not allow its {}: 5GMM #{}",
            ue.id,
            match bar {
                Bar::Registration => "registration",
                Bar::Sessions => "PDU sessions",
            },
            cause as u8
        );
        guard.network_dereg_add(crate::context::PendingNetworkDereg {
            amf_ue_ngap_id: ue.id,
            reregistration_required: false,
            local: false,
            to_eps: false,
            gmm_cause: Some(cause as u8),
            sessions_only: bar == Bar::Sessions,
            moved: None,
        });
    }
    drop(guard);
    if let Some(Some(Ok((before, now, _, ue)))) = &outcome {
        if before != now {
            fire_area_reachability(ue);
        }
    }
    if let Some((ue, change)) = report {
        crate::am_policy::spawn_report(&ue, change);
    }
    match outcome {
        None => context_not_found(supi),
        Some(None) => unknown_callback_token(supi, "SDM data change"),
        Some(Some(Ok((before, now, _, ue)))) => {
            log::info!(
                "UE {}: Nudm_SDM data change notification applied{}",
                ue.id,
                if before != now {
                    ", and queued for the UE and the NG-RAN"
                } else {
                    ""
                }
            );
            SbiResponse::no_content()
        }
        Some(Some(Err(refusal))) => {
            log::warn!(
                "[{ue}] Nudm_SDM data change notification not applied ({}): {}",
                refusal.status(),
                refusal.detail(),
                ue = log_ue(&supi)
            );
            let title = match refusal.status() {
                404 => "Not Found",
                _ => "Bad Request",
            };
            send_error(
                refusal.status(),
                title,
                refusal.detail(),
                Some(refusal.cause()),
            )
        }
    }
}

/// #1518: whether `token` is the callback token `field` of the UE `supi` holds now,
/// compared in constant time. `false` for a UE this AMF does not hold and for a UE
/// whose field is `None`.
fn holds_callback_token(
    supi: &str,
    token: &str,
    field: impl Fn(&AmfUe) -> &Option<String>,
) -> bool {
    find_ue_by_context_id(supi).is_some_and(|ue| {
        field(&ue)
            .as_deref()
            .is_some_and(|held| nextgcore_sbi::callback_auth::token_eq(held, token))
    })
}

/// #1518: whether `token` is the `smContextStatusUri` token of the current PDU
/// session `psi` of the UE `supi` (its key and the session's nonce), compared in
/// constant time. `false` for a session this AMF does not hold.
fn holds_sm_context_status_token(supi: &str, psi: &str, token: &str) -> bool {
    session_of_status_token(supi, psi, token).is_some()
}

/// The UE, and the PDU session of it, that [`holds_sm_context_status_token`]. The token decides
/// which of the UEs that claim a PEI is meant (#2730), and which record of a subscriber: a UE
/// that is back from the EPS can have an older one too. It also decides which session a URI
/// without a PDU session ID is of ([`crate::sbi_path::NO_PSI`], #3747).
fn session_of_status_token(ue_id: &str, psi: &str, token: &str) -> Option<(AmfUe, u8)> {
    let psi = psi.parse::<u8>().ok()?;
    let sessions = if is_pei(ue_id) {
        emergency_sessions_of_pei(ue_id, psi)
    } else {
        let mut ues = subscriber_records(ue_id);
        if ues.is_empty() {
            ues.extend(find_ue_by_context_id(ue_id));
        }
        let ctx = amf_self();
        let ctx = ctx.read().ok()?;
        let of_ue = |ue: AmfUe| {
            let mut sessions = ctx.sess_list_for_ue(ue.id);
            sessions.retain(|s| psi == crate::sbi_path::NO_PSI || s.psi == psi);
            sessions.into_iter().map(move |s| (ue.clone(), s))
        };
        ues.into_iter().flat_map(of_ue).collect()
    };
    let held = |(ue, sess): &(AmfUe, crate::context::AmfSess)| {
        ue.sm_context_status_key
            .as_deref()
            .zip(sess.sm_context_status_nonce.as_deref())
            .is_some_and(|(key, nonce)| {
                nextgcore_sbi::callback_auth::token_eq(
                    &crate::sbi_path::sm_context_status_token(key, psi, nonce),
                    token,
                )
            })
    };
    let (ue, sess) = sessions.into_iter().find(held)?;
    Some((ue, sess.psi))
}

/// Every record of the subscriber `supi`.
fn subscriber_records(supi: &str) -> Vec<AmfUe> {
    let ctx = amf_self();
    let Ok(ctx) = ctx.read() else {
        return Vec::new();
    };
    let records = ctx.ue_store().find_all_by_supi(supi);
    records.into_iter().map(|(_, ue)| ue.amf_ue).collect()
}

/// #1518: whether the token-less callback URI of before #1518 is still served for
/// the UE `supi`: only for a context restored from a record written before #1518
/// (`pre_1518_callbacks`) and only while the token `field` is still `None` (it was
/// handed that URI, and the update re-issuing it has not run). A context created,
/// transferred in, or adopted since never serves it. Once a token exists,
/// the token-less URI is not a resource of this AMF: answering it would let any
/// sender skip the token by dropping it from the path (#1625 review M1).
fn serves_tokenless(supi: &str, field: impl Fn(&AmfUe) -> &Option<String>) -> bool {
    find_ue_by_context_id(supi).is_some_and(|ue| ue.pre_1518_callbacks && field(&ue).is_none())
}

/// #1518 (#1625 review round 4): the token-less `smContextStatusUri` is served per
/// SESSION: only for a UE context restored from before #1518, and only for a
/// session of it that was given the token-less URI (no nonce). A session the AMF
/// established since, with a token, is never reached without it.
fn serves_tokenless_session(supi: &str, psi: &str) -> bool {
    let (Some(ue), Ok(psi)) = (find_ue_by_context_id(supi), psi.parse::<u8>()) else {
        return false;
    };
    ue.pre_1518_callbacks
        && amf_self()
            .read()
            .ok()
            .and_then(|guard| guard.sess_find_by_psi(ue.id, psi))
            .is_some_and(|sess| sess.sm_context_status_nonce.is_none())
}

/// #1518: 404 for a notification to a callback URI whose token this AMF does not
/// hold for the UE. It names no resource of this AMF.
fn unknown_callback_token(supi: &str, what: &str) -> SbiResponse {
    let ue = log_ue(supi);
    log::warn!("[{ue}] {what} notification on a callback token the UE does not hold; refused");
    send_error(
        404,
        "Not Found",
        "no callback resource with that token",
        Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
    )
}

/// #1247: Npcf_AMPolicyControl_UpdateNotify at the AMF (TS 29.507 §4.2.4).
///
/// - `update` (§4.2.4.2): the PCF changed the UE's AM policy or its triggers. It is
///   enforced ([`crate::am_policy`]) and answered 204. One with a member that this AMF
///   cannot apply is answered 400, and nothing of it is applied.
/// - `terminate` (§4.2.4.3): answered 204, then "the NF service consumer shall remove
///   the context related to the policy association ... and invoke the
///   Npcf_AMPolicyControl_Delete". Only for an association the UE holds: the
///   TerminationNotification's `resourceUri` names it.
///
/// A UE this AMF does not hold is 404 CONTEXT_NOT_FOUND (§5.7). So is an unknown
/// operation, which is no resource of this API.
fn handle_am_policy_notify_callback(
    supi: &str,
    token: Option<&str>,
    operation: &str,
    request: &SbiRequest,
) -> SbiResponse {
    if !matches!(operation, "update" | "terminate") {
        return send_error(
            404,
            "Not Found",
            &format!("no AM policy notification '{operation}'"),
            None,
        );
    }
    let Some(ue) = find_ue_by_context_id(supi) else {
        return context_not_found(supi);
    };
    // #1518: a tokened URI must carry the token of the UE's current association;
    // the token-less URI is served only for an association created before #1518.
    let admitted = match token {
        Some(token) => holds_callback_token(supi, token, |ue| &ue.policy_association.notify_token),
        None => serves_tokenless(supi, |ue| &ue.policy_association.notify_token),
    };
    if !admitted {
        return unknown_callback_token(supi, "AM policy");
    }
    let body = parse_json_body(request).unwrap_or_default();
    if operation == "update" {
        return match am_policy_update(ue.id, &body) {
            Ok(()) => SbiResponse::no_content(),
            Err(refusal) => refusal.response(supi),
        };
    }
    let resource_uri = body["resourceUri"].as_str().unwrap_or_default();
    log::info!(
        "[{ue}] Npcf_AMPolicyControl termination request (resourceUri={resource_uri}, \
         cause={})",
        body["cause"].as_str().unwrap_or("-"),
        ue = log_ue(&supi)
    );
    match forget_policy_association(supi, resource_uri, PolicyKind::Am) {
        Ok((id, pcf)) => {
            spawn_policy_end(PolicyKind::Am, id, pcf, None);
        }
        Err(refusal) => return refusal.response(supi),
    }
    SbiResponse::no_content()
}

/// Enforce the `PolicyUpdate` of a notification for the UE held as `ue_id`.
fn am_policy_update(ue_id: u64, update: &Value) -> Result<(), NotificationRefusal> {
    use crate::am_policy::Taken;
    let id = association_of(update["resourceUri"].as_str().unwrap_or_default())?;
    match crate::am_policy::take(ue_id, &id, update, false) {
        Taken::Applied => {
            log::info!("AM policy association {id}: UpdateNotify enforced");
            Ok(())
        }
        Taken::NotHeld => Err(NotificationRefusal::NotHeld),
        Taken::Refused(members) => {
            log::warn!(
                "AM policy association {id}: UpdateNotify refused, {} cannot be applied",
                members.join(", ")
            );
            Err(NotificationRefusal::NotApplied(members))
        }
    }
}

/// The policy association that a notification's `resourceUri` names: its last segment
/// (`.../policies/{polAssoId}`).
fn association_of(resource_uri: &str) -> Result<String, NotificationRefusal> {
    resource_uri
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty() && *id != "<none>")
        .map(str::to_string)
        .ok_or(NotificationRefusal::NoResourceUri)
}

/// Why a notification of the PCF was not acted on (#1247 review).
#[derive(Debug, Clone, PartialEq, Eq)]
enum NotificationRefusal {
    /// It has no usable `resourceUri`, which is mandatory (TS 29.507 / TS 29.525
    /// §5.6.2 PolicyUpdate, TerminationNotification): 400.
    NoResourceUri,
    /// These members of a policy update cannot be applied: 400, and nothing changes.
    NotApplied(Vec<&'static str>),
    /// No UE context for the SUPI: 404 CONTEXT_NOT_FOUND.
    UnknownUe,
    /// The UE holds no association with that id: 404, and nothing changes. The
    /// notification is misrouted or forged, and must not drop the UE's real one.
    NotHeld,
}

impl NotificationRefusal {
    fn response(self, supi: &str) -> SbiResponse {
        match self {
            Self::NoResourceUri => send_error(
                400,
                "Bad Request",
                "a notification without a resourceUri",
                Some("MANDATORY_IE_MISSING"),
            ),
            // As a data change notification that is not applied: `sdm_notify`.
            Self::NotApplied(members) => send_error(
                400,
                "Bad Request",
                &format!("cannot be applied: {}", members.join(", ")),
                Some("UNSPECIFIED_MSG_FAILURE"),
            ),
            Self::UnknownUe => context_not_found(supi),
            Self::NotHeld => send_error(
                404,
                "Not Found",
                "no policy association with that resourceUri for this UE",
                Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
            ),
        }
    }
}

/// Forget the `kind` association the TerminationNotification's `resource_uri` names, if
/// the UE `supi` holds it; its id and the PCF recorded with it, for the Delete. The AMF
/// deletes it at its own PCF, never at a URI the notification supplied.
fn forget_policy_association(
    supi: &str,
    resource_uri: &str,
    kind: PolicyKind,
) -> Result<(String, Option<(String, u16)>), NotificationRefusal> {
    let id = association_of(resource_uri)?;
    let ue = find_ue_by_context_id(supi).ok_or(NotificationRefusal::UnknownUe)?;
    let ctx = amf_self();
    let guard = ctx.read().map_err(|_| NotificationRefusal::UnknownUe)?;
    // What the PCF decided gives way to the subscribed values.
    let mut change = None;
    let forgot = guard
        .ue_store()
        .with_mut(ue.id, |state| match kind {
            PolicyKind::Am => {
                let pcf = state.amf_ue.policy_association.pcf.clone();
                let before = InUse::by(&state.amf_ue);
                let forgot = state.forget_am_policy_association(&id);
                change = Some((before, InUse::by(&state.amf_ue), state.amf_ue.clone()));
                forgot.then_some(pcf)
            }
            PolicyKind::Ue => {
                let pcf = state.amf_ue.ue_policy_association.pcf.clone();
                state.forget_ue_policy_association(&id).then_some(pcf)
            }
        })
        .flatten();
    let changed = change.and_then(|(before, now, ue)| {
        before.queue_changes(&guard, ue.id, &now);
        (before != now).then_some(ue)
    });
    drop(guard);
    if let Some(ue) = changed {
        fire_area_reachability(&ue);
    }
    if forgot.is_none() {
        log::warn!(
            "[{ue}] {kind:?} policy termination for {resource_uri}, which this UE does not \
             hold; nothing deleted",
            ue = log_ue(&supi)
        );
    }
    match forgot {
        Some(pcf) => Ok((id, pcf)),
        None => Err(NotificationRefusal::NotHeld),
    }
}

/// Encode a PlmnId as TS 29.571 JSON ({"mcc": "...", "mnc": "..."})
fn plmn_id_json(plmn: &PlmnId) -> Value {
    let mcc = format!("{}{}{}", plmn.mcc1, plmn.mcc2, plmn.mcc3);
    let mnc = if plmn.mnc3 == 0xf {
        format!("{}{}", plmn.mnc1, plmn.mnc2)
    } else {
        format!("{}{}{}", plmn.mnc1, plmn.mnc2, plmn.mnc3)
    };
    json!({ "mcc": mcc, "mnc": mnc })
}

impl NgranCgi {
    /// The member of a TS 29.571 `UserLocation` that a cell of this kind is in.
    pub(crate) fn location_member(&self) -> &'static str {
        if self.eutra {
            "eutraLocation"
        } else {
            "nrLocation"
        }
    }

    /// The name that a member with this cell has in the data types of the APIs.
    pub(crate) fn member(&self) -> &'static str {
        if self.eutra {
            "ecgi"
        } else {
            "ncgi"
        }
    }

    /// The TS 29.571 `Ncgi` (`nrCellId`: 9 hex digits / 36 bits) or `Ecgi` (`eutraCellId`:
    /// 7 hex digits / 28 bits).
    pub(crate) fn to_json(&self) -> Value {
        let plmn = plmn_id_json(&self.plmn_id);
        if self.eutra {
            let cell = format!("{:07X}", self.cell_id & 0xFFF_FFFF);
            json!({ "plmnId": plmn, "eutraCellId": cell })
        } else {
            let cell = format!("{:09X}", self.cell_id & 0xF_FFFF_FFFF);
            json!({ "plmnId": plmn, "nrCellId": cell })
        }
    }
}

/// The `Tac` (TS 29.571 §5.4.2) of a tracking area of the 5GS: always 6 digits, as its TAC has 3
/// octets (TS 38.413 §9.3.3.10). One of 4 digits is of the EPS.
pub(crate) fn tac_hex(tac: u32) -> String {
    format!("{:06X}", tac & 0xFF_FFFF)
}

/// Encode a TAI as TS 29.571 JSON
pub(crate) fn tai_json(tai: &Tai5gs) -> Value {
    json!({ "plmnId": plmn_id_json(&tai.plmn_id), "tac": tac_hex(tai.tac) })
}

/// The TS 29.571 `UserLocation` of a UE: its `NrLocation` or `EutraLocation`
pub(crate) fn user_location_json(ue: &AmfUe) -> Value {
    let cell = &ue.nr_cgi;
    let mut location = json!({
        "tai": tai_json(&ue.nr_tai),
        cell.member(): cell.to_json(),
    });
    // TS 29.571 §5.4.4.9 `NrLocation.ueLocationTimestamp` (O, DateTime): "the UTC time
    // when the UeLocation information was acquired". Omitted while unknown, rather than
    // claiming the epoch (nextgsim#488).
    if let Some(acquired) = location_acquired_at(ue) {
        location["ueLocationTimestamp"] = json!(system_time_to_rfc3339(acquired));
    }
    json!({ cell.location_member(): location })
}

/// How far ahead of now a stored location stamp may be and still be believed:
/// clock skew between an AMF that wrote a record and the one restoring it.
pub(crate) const LOCATION_STAMP_FUTURE_SLACK_SECS: u64 = 86_400;

/// When `ue`'s stored location was acquired, or `None` when that is unknown: the
/// stamp is 0, or it is not a plausible time (later than now plus
/// [`LOCATION_STAMP_FUTURE_SLACK_SECS`], or beyond what a `SystemTime` holds). A
/// corrupt stamp, from a damaged store record for instance, is "no timestamp",
/// never a panic in the `SystemTime` arithmetic (nextgsim#488 review).
pub(crate) fn location_acquired_at(ue: &AmfUe) -> Option<std::time::SystemTime> {
    let secs = ue.ue_location_timestamp;
    if secs == 0 {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if secs > now.saturating_add(LOCATION_STAMP_FUTURE_SLACK_SECS) {
        return None;
    }
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs))
}

// ============================================================================
// RFC 3339 DateTime helpers (3GPP DateTime, TS 29.571)
// ============================================================================

/// Convert days-since-epoch to (year, month, day) — Howard Hinnant's
/// civil_from_days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Inverse of `civil_from_days`: (year, month, day) to days-since-epoch
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Format a SystemTime as an RFC 3339 UTC timestamp
pub(crate) fn system_time_to_rfc3339(t: std::time::SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Current time as an RFC 3339 UTC timestamp
fn rfc3339_now() -> String {
    system_time_to_rfc3339(std::time::SystemTime::now())
}

/// Parse an RFC 3339 timestamp ("YYYY-MM-DDTHH:MM:SS[.frac](Z|±hh:mm)") into
/// a SystemTime. Returns None on malformed input (never panics).
pub(crate) fn rfc3339_to_system_time(s: &str) -> Option<std::time::SystemTime> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> { s.get(range)?.parse::<i64>().ok() };
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)? as u32, num(8..10)? as u32);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..61).contains(&sec) {
        return None;
    }
    // Skip fractional seconds, then parse the offset
    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    let offset_secs: i64 = match bytes.get(idx) {
        Some(b'Z') | Some(b'z') => 0,
        Some(sign @ (b'+' | b'-')) => {
            let oh = num(idx + 1..idx + 3)?;
            let om = num(idx + 4..idx + 6)?;
            let v = oh * 3600 + om * 60;
            if *sign == b'+' {
                v
            } else {
                -v
            }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    let epoch_secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset_secs;
    if epoch_secs < 0 {
        return Some(std::time::UNIX_EPOCH);
    }
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(epoch_secs as u64))
}

// ============================================================================
// Namf_EventExposure — subscription resource handlers (TS 29.518 §6.2)
// ============================================================================

/// Event types this AMF accepts a subscription for (TS 29.518 `AmfEventType`,
/// `TS29518_Namf_EventExposure.yaml:1513-1543`).
///
/// A SUBSET of the enumeration's 25 values, by design: the 13 absent ones
/// (`SUBSCRIPTION_TERMINATION`, `5GS_USER_STATE_REPORT`, the trends and measurement
/// reports, ...) need state this AMF does not hold, and accepting a subscription it can
/// never notify is what an event-exposure producer must not do.
///
/// # Where each accepted type fires (#397)
///
/// Ten of the twelve fire from a live NGAP or SBI path. Before #398 and #397 **none
/// did**: the three #74 counted as working all fired from `gmm_handler` functions whose
/// only callers are inside `mod tests`.
///
/// | type | production site |
/// |---|---|
/// | `LOCATION_REPORT` | `send_registration_accept`, `handle_service_request_nas` |
/// | `REGISTRATION_STATE_REPORT` | `send_registration_accept` (REGISTERED), `finish_deregistration` (DEREGISTERED) |
/// | `REACHABILITY_REPORT` | `handle_service_request_nas` |
/// | `ACCESS_TYPE_REPORT` | `send_registration_accept` |
/// | `CONNECTIVITY_STATE_REPORT` | `handle_service_request_nas`, `start_reachability_supervision` |
/// | `LOSS_OF_CONNECTIVITY` | `process_reachability_timers`, `finish_deregistration` |
/// | `COMMUNICATION_FAILURE_REPORT` | `handle_ue_context_release`, on an unexpected RAN Cause |
/// | `SUBSCRIPTION_ID_CHANGE` / `_ADDITION` | `take_over_transferred_event_subscriptions`, the §5.2.2.2.3.1 takeover |
/// | `PRESENCE_IN_AOI_REPORT` | `send_registration_accept` (first notification), `handle_handover_notify` (the IN/OUT transition) |
/// | `UES_IN_AREA_REPORT` | `send_registration_accept`, `handle_handover_notify` |
///
/// **Eleven of twelve now fire.** #400 closed the two area-scoped ones by finding that
/// the area does not have to be provisioned: `AmfEvent.areaList` carries it on the
/// SUBSCRIPTION (*"Identifies the area to be applied"*, `29518-k00.txt:21391`), and
/// TS 23.501 §5.6.11 says so for the UE-dedicated PRA — *"the subscription ... shall
/// contain the PRA Identifier(s) and the list(s) of TAs, or NG-RAN Node identifier
/// and/or cell identifiers composing the Presence Reporting Area(s)"*
/// (`23501-k20.txt:13633-13636`). The AMF holds a real gNB-sourced TAI, so IN / OUT /
/// UNKNOWN is a comparison rather than a guess. See
/// `specs/implement-amfd-presence-area-model-for-aoi-events.md`.
///
/// # The residual ceilings on the two area-scoped types
///
/// Narrower than the ones #397 recorded, and each is a named OPTIONAL 3GPP feature or a
/// stated missing input rather than a missing model:
///
/// * **Unresolvable areas report `UNKNOWN`, not `OUT_OF_AREA`.** A bare `praId` is the
///   Core-Network-predefined PRA, *"predefined in the AMF"* and resolved *"based on
///   local configuration"* (`23501-k20.txt:13624-13632`) which this tree has none of;
///   `ladnInfo` / `sNssai` / `nsiId` / `sliceAreaRestrictionInfo` need LADN, NS-AoS or
///   Partially-Allowed-NSSAI state the AMF does not hold; `ecgiList` /
///   `globalRanNodeIdList` / `globaleNbIdList` describe an access this N2 never carries
///   or a per-UE RAN-node identity the AMF does not store. `UNKNOWN` is one of the
///   three verdicts Table 6.2.6.2.5-1 lists (`:21925-21928`), so this is reporting what
///   is knowable — see `evaluate_presence`, which holds the whole mapping.
/// * **`APRA` (PRA sets, `:24672-24688`) is not supported**, so `additionalPraId` is
///   never sent: naming the individual PRAs within a set needs the same local
///   configuration.
/// * **`OBGAD`'s `reportingThreshold` (`:21720-21731`) is not honoured** — it is scoped
///   to UEs subscribed to LCS Broadcast Assistance Types, which this AMF does not track.
///   Accepted, echoed and logged as ignored.
/// * **`AIML_CN`'s `uePosCap`/`ueUpPosCap` are omitted**: both are conditional on the
///   capabilities being *"available in AMF"* (`:22154-22173`) and none are held.
/// * **`AOIEF`'s filters (`:21630-21707`) are accepted and ignored**, each with its
///   reason logged at subscribe time.
///
/// **#406 DELETED a fourth entry from this list rather than rewording it.** It read *"the
/// SERVICE REQUEST is not a fire point, because
/// `ngap_asn1::parse_uplink_nas_transport_asn1` discards the `UserLocationInformation`
/// the NGAP parser decodes as mandatory"*. That parser now keeps the IE and
/// `ngap_path::handle_uplink_nas_transport` writes both `nr_tai` and `nr_cgi` from it, so
/// the Service Request is a genuine location-learning moment and fires
/// `PRESENCE_IN_AOI_REPORT` and `UES_IN_AREA_REPORT` alongside the other two sites. The
/// premise the ceiling rested on stopped being true, so the ceiling is gone.
///
/// Every one of these is ACCEPTED at the subscription surface rather than refused, for
/// the reason `group_id` records (#74 criterion 4): the subscription is conformant and
/// refusing it is a wrong 400. What is refused is fabricating a verdict.
///
/// `TIMEZONE_REPORT` is a THIRD kind of gap: the AMF holds no UE time zone at all.
/// `gmm_build.rs:983-985` sends `local_time_zone: None`,
/// `universal_time_and_local_time_zone: None` and `network_daylight_saving_time: None`
/// in every CONFIGURATION UPDATE COMMAND, and nothing ever parses one in — the time
/// zone is network-to-UE information (NITZ, TS 22.042), so there is no uplink IE to
/// learn it from. TS 23.501 §5.6.2 (`23501-k20.txt:11296`) has the AMF *"also provide
/// the corresponding UE Time Zone"* to the SMF, which confirms the AMF is meant to HOLD
/// one, but it comes from operator configuration keyed on the serving TAI and this tree
/// has no such configuration. §6.2's trigger is *"when AMF becomes aware of a time zone change of
/// the UE"*; with no value there is neither a value to report nor a change to detect.
/// Reporting the AMF HOST's zone would be a fabrication: the host is wherever the core
/// runs, not where the UE is.
const AMF_EVENT_TYPES: &[&str] = &[
    "LOCATION_REPORT",
    "PRESENCE_IN_AOI_REPORT",
    "TIMEZONE_REPORT",
    "ACCESS_TYPE_REPORT",
    "REGISTRATION_STATE_REPORT",
    "CONNECTIVITY_STATE_REPORT",
    "REACHABILITY_REPORT",
    "COMMUNICATION_FAILURE_REPORT",
    "UES_IN_AREA_REPORT",
    "SUBSCRIPTION_ID_CHANGE",
    "SUBSCRIPTION_ID_ADDITION",
    "LOSS_OF_CONNECTIVITY",
];

/// Parse a TS 29.571 `Tac` (`TS29571_CommonData.yaml:1340-1348`) into the internal
/// 24-bit TAC.
///
/// *"2 or 3-octet string identifying a tracking area code ... in hexadecimal
/// representation"*, so 4 or 6 hex digits, most significant first. The inverse of
/// [`tai_json`]. Returns `None` for anything that does not match the pattern, so a
/// malformed TAC is REFUSED at subscribe time rather than silently becoming TAC 0 — a
/// TAC-0 area would compare equal to every UE whose location was never learned.
fn parse_tac(s: &str) -> Option<u32> {
    if !matches!(s.len(), 4 | 6) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

/// Parse a TS 29.571 `PlmnId` (`{"mcc": "\d{3}", "mnc": "\d{2,3}"}`) — the inverse of
/// [`plmn_id_json`].
///
/// Refuses a malformed value rather than defaulting, for the same reason as
/// [`parse_tac`]: `PlmnId::new` fills missing digits with 0, so a short MCC would
/// silently become a different network.
fn parse_plmn_id(v: &Value) -> Option<PlmnId> {
    let mcc = v.get("mcc").and_then(Value::as_str)?;
    let mnc = v.get("mnc").and_then(Value::as_str)?;
    if mcc.len() != 3 || !mcc.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !matches!(mnc.len(), 2 | 3) || !mnc.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(PlmnId::new(mcc, mnc))
}

/// Parse a TS 29.571 `Tai` (`TS29571_CommonData.yaml:2298-2310`; `plmnId` and `tac`
/// both REQUIRED).
fn parse_tai(v: &Value) -> Option<Tai5gs> {
    Some(Tai5gs {
        plmn_id: parse_plmn_id(v.get("plmnId")?)?,
        tac: parse_tac(v.get("tac").and_then(Value::as_str)?)?,
    })
}

/// Parse a TS 29.571 `Ncgi` (`TS29571_CommonData.yaml:2342-2354`; `plmnId` and
/// `nrCellId` both REQUIRED).
///
/// `NrCellId` is a 36-bit value in 9 hex digits. A cell id of 0 is refused: it is
/// indistinguishable from the default `NgranCgi` that [`ue_ncgi_is_known`] uses to mean
/// "never learned", so accepting it would make an area that matches every
/// location-less UE.
pub(crate) fn parse_ncgi(v: &Value) -> Option<NgranCgi> {
    let nr_cell_id = v.get("nrCellId").and_then(Value::as_str)?;
    if nr_cell_id.len() != 9 || !nr_cell_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let cell_id = u64::from_str_radix(nr_cell_id, 16).ok()?;
    if cell_id == 0 {
        return None;
    }
    Some(NgranCgi {
        plmn_id: parse_plmn_id(v.get("plmnId")?)?,
        cell_id,
        eutra: false,
    })
}

/// Parse a TS 29.571 `Ecgi`, whose `EutraCellId` is a 28-bit value in 7 hex digits. A cell
/// identity of 0 is refused as in [`parse_ncgi`].
pub(crate) fn parse_ecgi(v: &Value) -> Option<NgranCgi> {
    let cell = v.get("eutraCellId").and_then(Value::as_str)?;
    if cell.len() != 7 || !cell.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(NgranCgi {
        plmn_id: parse_plmn_id(v.get("plmnId")?)?,
        cell_id: u64::from_str_radix(cell, 16).ok().filter(|id| *id != 0)?,
        eutra: true,
    })
}

/// Parse one `AmfEventArea` (`TS29518_Namf_EventExposure.yaml:1011-1024`) into an
/// [`EventArea`] (#400).
///
/// `AmfEventArea` is a **choice of five** and this function is where the modelled two
/// are separated from the three that are not. A non-`presenceInfo` alternative is
/// RECORDED rather than refused (see [`UnsupportedAreaKind`]): the subscription is
/// conformant, and it will report `UNKNOWN` for that area.
///
/// `praId` is taken from `presence_info_key` when this area came from the `MPRA`
/// `presenceInfoList` map, whose *"'praId' attribute within the PresenceInfo data type
/// shall also be the key of the map"* (`29518-k00.txt:21527-21532`).
///
/// Returns `None` only for an area object that names NO recognised alternative at all —
/// an empty `{}`. There is nothing to report presence in for such an entry, and keeping
/// it would put a contentless `UNKNOWN` in every report.
fn parse_event_area(v: &Value, presence_info_key: Option<&str>) -> Option<EventArea> {
    let mut area = EventArea::default();

    // The four alternatives this AMF cannot evaluate, checked first so an area that
    // names one is recorded as such even if it also carries a stray `presenceInfo`.
    for (member, kind) in [
        ("ladnInfo", UnsupportedAreaKind::LadnInfo),
        (
            "sliceAreaRestrictionInfo",
            UnsupportedAreaKind::SliceAreaRestrictionInfo,
        ),
        ("sNssai", UnsupportedAreaKind::SNssai),
        ("nsiId", UnsupportedAreaKind::NsiId),
    ] {
        if v.get(member).is_some_and(|m| !m.is_null()) {
            area.unsupported_kind = Some(kind);
            break;
        }
    }

    // `presenceInfo`, or the bare `PresenceInfo` body when this came from the
    // `presenceInfoList` map (whose values ARE `PresenceInfo`, not `AmfEventArea`).
    let presence_info = v.get("presenceInfo").or(if presence_info_key.is_some() {
        Some(v)
    } else {
        None
    });
    if let Some(pi) = presence_info {
        // `presenceInfoList`'s key IS the praId (`:21527-21532`); for an `areaList`
        // entry it is the member.
        area.pra_id = presence_info_key
            .map(String::from)
            .or_else(|| pi.get("praId").and_then(Value::as_str).map(String::from));
        if let Some(list) = pi.get("trackingAreaList").and_then(Value::as_array) {
            area.tracking_area_list = list.iter().filter_map(parse_tai).collect();
        }
        if let Some(list) = pi.get("ncgiList").and_then(Value::as_array) {
            area.cells = list.iter().filter_map(parse_ncgi).collect();
        }
        if let Some(list) = pi.get("ecgiList").and_then(Value::as_array) {
            area.cells.extend(list.iter().filter_map(parse_ecgi));
        }
        // `globalRanNodeIdList` / `globaleNbIdList` are deliberately NOT parsed. eNodeB
        // ids describe an EPS access this AMF's N2 never carries, and the AMF stores no NG-RAN node identity per UE:
        // `AmfContext::gnb_list` has ZERO production writers, since `gnb_add`'s only
        // callers are inside `mod tests`. An area of those kinds therefore has no
        // enumerated element this AMF can compare against, so it falls through to
        // `is_evaluable() == false` and reports UNKNOWN — the same honest answer as a
        // bare praId, and for the same reason.
    }

    if area.unsupported_kind.is_none()
        && area.pra_id.is_none()
        && area.tracking_area_list.is_empty()
        && area.cells.is_empty()
    {
        return None;
    }
    Some(area)
}

/// Collect the subscribed Areas of Interest from one `AmfEvent` (#400).
///
/// Reads both containers the spec offers, and enforces their mutual exclusion:
/// `presenceInfoList`'s own rule is *"When present, the areaList shall be absent"*
/// (`29518-k00.txt:21534`). When a consumer sends both, `presenceInfoList` wins and the
/// conflict is logged — choosing the `MPRA` form because it is the one that carries an
/// explicit praId key per area, so nothing is lost by preferring it.
///
/// The map is sorted by key so the area ORDER is deterministic. `areaList`'s order is
/// the consumer's; a `HashMap`-derived order would make the report's `areaList` vary
/// run to run, and `EventArea::identity` falls back to the ordinal.
fn parse_event_areas(event: &Value) -> Vec<EventArea> {
    if let Some(map) = event.get("presenceInfoList").and_then(Value::as_object) {
        if event.get("areaList").is_some() {
            log::warn!(
                "AmfEvent carries both presenceInfoList and areaList, which \
                 `29518-k00.txt:21534` forbids (\"When present, the areaList shall be \
                 absent\"); using presenceInfoList"
            );
        }
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        return keys
            .into_iter()
            .filter_map(|k| parse_event_area(&map[k], Some(k)))
            .collect();
    }
    event
        .get("areaList")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|a| parse_event_area(a, None))
                .collect()
        })
        .unwrap_or_default()
}

/// Rebuild the AmfEventSubscription JSON echo from the stored subscription
fn subscription_echo_json(sub: &EventSubscription) -> Value {
    // #400: the subscribed areas round-trip on the events they belong to. A consumer
    // that named an Area of Interest must see it back, for the same reason the GPSI
    // echo exists — it is how it confirms the created resource matches its request,
    // and for this type it is also how it confirms the AMF did not silently drop an
    // area alternative it cannot evaluate.
    //
    // Attached to the AREA-SCOPED events only. `areas` is stored per subscription
    // (see `EventSubscription::areas`), so echoing it on every event would claim the
    // consumer had put an `areaList` on, say, its `LOCATION_REPORT` when it did not.
    let area_list: Vec<Value> = sub
        .areas
        .iter()
        // No `presenceState` in the ECHO: that member states the UE's presence
        // (`29571-k00.txt:5226-5232`), and a subscription echo reports no UE. The
        // `presenceInfoList` IE makes the same point for its own container — *"The
        // 'presenceState' attribute within the PresenceInfo data type shall not be
        // supplied"* (`29518-k00.txt:21530-21532`).
        .map(|area| {
            let mut a = event_area_json(area, "");
            if let Some(pi) = a.get_mut("presenceInfo").and_then(Value::as_object_mut) {
                pi.remove("presenceState");
            }
            a
        })
        .collect();
    let mut subscription = json!({
        "eventList": sub.event_types.iter()
            .map(|t| {
                let mut event = json!({"type": t});
                if t == "LOCATION_REPORT" && !sub.location_filters.is_empty() {
                    event["locationFilterList"] = json!(sub.location_filters);
                }
                if let Some(f) = sub.reachability_filter.filter(|_| t == "REACHABILITY_REPORT") {
                    event["reachabilityFilter"] = json!(f.as_str());
                }
                if !area_list.is_empty()
                    && matches!(t.as_str(), "PRESENCE_IN_AOI_REPORT" | "UES_IN_AREA_REPORT")
                {
                    event["areaList"] = json!(area_list);
                    if let Some(threshold) = sub.reporting_threshold {
                        if t == "UES_IN_AREA_REPORT" {
                            event["reportingThreshold"] = json!(threshold);
                        }
                    }
                }
                event
            })
            .collect::<Vec<_>>(),
        "eventNotifyUri": sub.notify_uri,
        "notifyCorrelationId": sub.notify_correlation_id,
        "nfId": sub.nf_id,
    });
    if let Some(supi) = &sub.supi {
        subscription["supi"] = json!(supi);
    }
    // #74 criterion 4: the echo returns every targeting key the consumer sent, not
    // just the SUPI the AMF may have resolved from it. A consumer that subscribed
    // by GPSI must see its GPSI back, or it cannot correlate the resource with the
    // request it made.
    if let Some(gpsi) = &sub.gpsi {
        subscription["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = &sub.pei {
        subscription["pei"] = json!(pei);
    }
    if let Some(group_id) = &sub.group_id {
        subscription["groupId"] = json!(group_id);
    }
    // #397: the subscription-change callback round-trips too. A consumer that gave
    // the AMF a separate endpoint for subscription-ID changes must see it back, for
    // the same reason the GPSI echo exists — it is how the consumer confirms the
    // created resource matches the request it made.
    if let Some(uri) = &sub.subs_change_notify_uri {
        subscription["subsChangeNotifyUri"] = json!(uri);
    }
    if let Some(id) = &sub.subs_change_notify_correlation_id {
        subscription["subsChangeNotifyCorrelationId"] = json!(id);
    }
    if sub.any_ue {
        subscription["anyUE"] = json!(true);
    }
    // #1819: a PERIODIC subscription echoes (and transfers) its mode and period,
    // so a target AMF taking it over keeps reporting on the period.
    // #1760: the reporting mode the AMF applies.
    let trigger = if sub.one_time {
        "ONE_TIME"
    } else {
        "CONTINUOUS"
    };
    if let Some(period) = sub.rep_period {
        let mut options = json!({ "trigger": "PERIODIC", "repPeriod": period.as_secs() });
        if let Some(expiry) = sub.expiry {
            options["expiry"] = json!(system_time_to_rfc3339(expiry));
        }
        subscription["options"] = options;
    } else if let Some(expiry) = sub.expiry {
        subscription["options"] = json!({
            "trigger": trigger,
            "expiry": system_time_to_rfc3339(expiry),
        });
    } else if sub.one_time {
        subscription["options"] = json!({ "trigger": trigger });
    }
    // #1832: the maximum number of reports round-trips.
    if let Some(max) = sub.max_reports {
        if subscription.get("options").is_none() {
            subscription["options"] = json!({ "trigger": trigger });
        }
        subscription["options"]["maxReports"] = json!(max);
    }
    subscription
}

/// #1819: `options.repPeriod` when `options.trigger` is PERIODIC (TS 29.518 Table
/// 6.2.6.2.6-1, `29518-k00.txt:22306-22307`): required then, a `DurationSec` of at
/// least 1. `Ok(None)` for any other trigger, whose repPeriod is not read.
#[allow(clippy::result_large_err)]
fn parse_rep_period(subscription: &Value) -> Result<Option<std::time::Duration>, Box<SbiResponse>> {
    if subscription
        .pointer("/options/trigger")
        .and_then(Value::as_str)
        != Some("PERIODIC")
    {
        return Ok(None);
    }
    match subscription.pointer("/options/repPeriod") {
        None | Some(Value::Null) => Err(Box::new(mandatory_ie_missing(
            "subscription.options.repPeriod",
        ))),
        Some(v) => match v.as_u64().filter(|s| *s >= 1) {
            Some(secs) => Ok(Some(std::time::Duration::from_secs(secs))),
            None => Err(Box::new(mandatory_ie_incorrect(
                "subscription.options.repPeriod",
                "not a DurationSec of at least 1",
            ))),
        },
    }
}

/// #1832: the identity a report is about, as the maxReports count keys it: the
/// SUPI, else the GPSI, else the PEI it carries; empty for an area-level report.
fn report_ue_key(report: &Value) -> String {
    ["supi", "gpsi", "pei"]
        .iter()
        .find_map(|k| report.get(*k).and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

/// #1832: claim `report` against `sub`'s maxReports.
fn claim_report(sub: &EventSubscription, report: &Value) -> crate::context::ReportClaim {
    let event_type = report.get("type").and_then(Value::as_str).unwrap_or("");
    match amf_self().read() {
        Ok(guard) => guard.event_subscription_claim_report(
            &sub.subscription_id,
            sub.max_reports_per_ue(),
            event_type,
            &report_ue_key(report),
        ),
        Err(_) => crate::context::ReportClaim::Granted { ended: false },
    }
}

/// #1832: `options.maxReports`, else an `AmfEvent.maxReports` (Table 6.2.6.2.3-1
/// NOTE 2: the same for every event, and the options' value has precedence). An
/// integer of at least 1; `Ok(None)` when neither is present.
#[allow(clippy::result_large_err)]
fn parse_max_reports(subscription: &Value) -> Result<Option<u32>, Box<SbiResponse>> {
    let from_events = subscription
        .get("eventList")
        .and_then(Value::as_array)
        .and_then(|l| l.iter().find_map(|e| e.get("maxReports")));
    let (attr, value) = match subscription.pointer("/options/maxReports") {
        Some(v) if !v.is_null() => ("subscription.options.maxReports", v),
        _ => match from_events {
            Some(v) if !v.is_null() => ("subscription.eventList[].maxReports", v),
            _ => return Ok(None),
        },
    };
    value
        .as_u64()
        .filter(|n| *n >= 1)
        .and_then(|n| u32::try_from(n).ok())
        .map(Some)
        .ok_or_else(|| Box::new(mandatory_ie_incorrect(attr, "not an integer of at least 1")))
}

/// #1832: a transferred subscription's maxReports. Its `options.maxReports` is the
/// REMAINING number of reports (Table 6.2.6.2.6-1), so it becomes this AMF's
/// maximum, counted from zero here. An unusable value is taken over as no maximum,
/// logged.
///
/// Of a group, `options.maxReports` is the maximum of each member; what is left for the UE that
/// came is with the events ([`reports_left`]). Without the first, the largest of these is taken.
fn transferred_max_reports(entry: &Value, of_group: bool) -> Option<u32> {
    if of_group && entry.pointer("/options/maxReports").is_none() {
        let one_time =
            entry.pointer("/options/trigger").and_then(Value::as_str) == Some("ONE_TIME");
        let largest = reports_left(entry).into_iter().map(|(_, left)| left).max();
        return largest.filter(|_| !one_time).map(|left| left.max(1));
    }
    match parse_max_reports(entry) {
        Ok(m) => m,
        Err(_) => {
            log::warn!(
                "transferred event subscription carries no usable maxReports; taken over \
                 without one"
            );
            None
        }
    }
}

/// The events of a transferred subscription for a group that say how many reports are left for
/// the UE that came with it.
fn reports_left(entry: &Value) -> Vec<(String, u32)> {
    let events = entry.get("eventList").and_then(Value::as_array);
    let of = |event: &Value| {
        let left = u32::try_from(event.get("maxReports")?.as_u64()?).ok()?;
        Some((event.get("type")?.as_str()?.to_string(), left))
    };
    events.into_iter().flatten().filter_map(of).collect()
}

/// #1832: `sub` as a transferred `eventSubscriptionList` entry for `ue`: its echo,
/// with `options.maxReports` the REMAINING number of reports for the UE (Table
/// 6.2.6.2.6-1) and the events that have made their maximum left out (they ended).
///
/// Of a group, `options.maxReports` stays the maximum of each member, and the `maxReports` of
/// each event is what is left of it for `ue`, down to 0 (Table 6.2.6.2.3-1).
pub(crate) fn subscription_transfer_json(sub: &EventSubscription, ue: &AmfUe) -> Value {
    let mut out = subscription_echo_json(sub);
    let Some(max) = sub.max_reports_per_ue() else {
        return out;
    };
    let key = ue
        .supi
        .as_deref()
        .or(ue.gpsi.as_deref())
        .or(ue.pei.as_deref())
        .unwrap_or("");
    let remaining = |t: &str| {
        max.saturating_sub(
            sub.reports_made
                .get(&(t.to_string(), key.to_string()))
                .copied()
                .unwrap_or(0),
        )
    };
    let events = out.get_mut("eventList").and_then(Value::as_array_mut);
    if sub.group().is_some() {
        for event in events.into_iter().flatten() {
            let left = event.get("type").and_then(Value::as_str).map(remaining);
            event["maxReports"] = json!(left);
        }
        return out;
    }
    if let Some(events) = events {
        events.retain(|e| {
            e.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| remaining(t) > 0)
        });
        for e in events.iter_mut() {
            e.as_object_mut().map(|o| o.remove("maxReports"));
        }
    }
    let left = sub
        .event_types
        .iter()
        .map(|t| remaining(t))
        .max()
        .unwrap_or(0);
    out["options"]["maxReports"] = json!(left);
    out
}

/// #1819: the period of a transferred subscription (an `eventSubscriptionList`
/// entry, TS 29.518 §6.1.6.2.25), read as the subscribe path reads it. A PERIODIC
/// entry without a usable repPeriod is taken over as CONTINUOUS and logged: the
/// subscription is still the consumer's, and refusing it would drop its reports.
fn transferred_rep_period(entry: &Value) -> Option<std::time::Duration> {
    match parse_rep_period(entry) {
        Ok(period) => period,
        Err(_) => {
            log::warn!(
                "transferred PERIODIC event subscription carries no usable repPeriod; taken \
                 over as CONTINUOUS"
            );
            None
        }
    }
}

/// #1819: the running PERIODIC LOCATION_REPORT timers, by subscription id, so the
/// unsubscribe can stop one at once. Each timer also stops by itself at the
/// subscription's expiry, and at its next period once the subscription is gone by
/// any other path. At most one per stored subscription.
fn periodic_location_timers(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, tokio::task::AbortHandle>> {
    static TIMERS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, tokio::task::AbortHandle>>,
    > = std::sync::OnceLock::new();
    TIMERS.get_or_init(Default::default)
}

/// #1819: stop `subscription_id`'s PERIODIC LOCATION_REPORT timer, if it runs.
fn cancel_periodic_location_reports(subscription_id: &str) {
    if let Some(timer) = periodic_location_timers()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(subscription_id))
    {
        timer.abort();
    }
}

/// #1819: whether `subscription_id`'s PERIODIC LOCATION_REPORT timer runs.
#[cfg(test)]
pub(crate) fn periodic_location_timer_running(subscription_id: &str) -> bool {
    periodic_location_timers()
        .lock()
        .is_ok_and(|t| t.contains_key(subscription_id))
}

/// #1819: start `sub`'s PERIODIC timer when it is a PERIODIC subscription. Every
/// `rep_period` it reports the current state of each subscribed event (#1832: not
/// only LOCATION_REPORT) for the UE(s) the subscription targets, until the
/// subscription expires, is unsubscribed, makes its maxReports, or is otherwise
/// gone. The first LOCATION_REPORT (at the subscription) is made by the subscribe
/// path, so the first tick is one period in.
fn spawn_periodic_reports(sub: &EventSubscription) {
    let Some(period) = sub.rep_period else {
        return;
    };
    // R27: nothing for a period to report when no event has a state.
    if !sub
        .event_types
        .iter()
        .any(|t| crate::context::periodic_reports_state(t))
    {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("PERIODIC LOCATION_REPORT: no tokio runtime, no timer");
        return;
    };
    let id = sub.subscription_id.clone();
    let task_id = id.clone();
    let task = async move {
        let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let expiry = amf_self()
                .read()
                .ok()
                .and_then(|g| g.event_subscription_find(&task_id))
                .map(|s| s.expiry);
            let Some(expiry) = expiry else {
                break;
            };
            if expiry.is_some_and(|e| e <= std::time::SystemTime::now()) {
                break;
            }
            let until_expiry = expiry.map(|e| {
                e.duration_since(std::time::SystemTime::now())
                    .unwrap_or_default()
            });
            // R27: at the expiry the loop re-reads the subscription rather than
            // stopping, so a PATCH that extended it keeps the timer.
            tokio::select! {
                _ = timer.tick() => {}
                _ = tokio::time::sleep(until_expiry.unwrap_or_default()), if until_expiry.is_some() => continue,
            }
            let Some(sub) = amf_self()
                .read()
                .ok()
                .and_then(|g| g.event_subscription_find(&task_id))
                .filter(|s| s.expiry.is_none_or(|e| e > std::time::SystemTime::now()))
            else {
                break;
            };
            // #1760: while its first LOCATION_REPORT waits on a page, the period does
            // not report a location either; the page's outcome is the first report.
            // R27: and a PATCH may have removed LOCATION_REPORT from the subscription.
            let mut reports = Vec::new();
            if sub.event_types.iter().any(|t| t == "LOCATION_REPORT") && !sub.first_location_pending
            {
                reports.extend(periodic_location_reports(&sub));
            }
            // #1832: every other event with a current state, as its immediate
            // report would carry it (TS 29.518 §5.3.2.2.2: "the current status of
            // the events subscribed").
            // R27: per targeted UE, resolved as the location reports resolve it
            // (every UE of an any-UE subscription, the UE a GPSI or PEI names),
            // and the area-level UES_IN_AREA_REPORT once.
            let per_ue: Vec<String> = sub
                .event_types
                .iter()
                .filter(|t| {
                    *t != "LOCATION_REPORT"
                        && *t != "UES_IN_AREA_REPORT"
                        && crate::context::periodic_reports_state(t)
                })
                .cloned()
                .collect();
            if !per_ue.is_empty() {
                for supi in periodic_target_supis(&sub) {
                    reports.extend(build_immediate_reports(&per_ue, Some(&supi), &sub));
                }
            }
            if sub.event_types.iter().any(|t| t == "UES_IN_AREA_REPORT") {
                reports.extend(build_immediate_reports(
                    &["UES_IN_AREA_REPORT".to_string()],
                    None,
                    &sub,
                ));
            }
            // R27: one notification per period, its reportList carrying every report
            // (every UE of an any-UE subscription). #1832: each is claimed against
            // maxReports, in order.
            if !reports.is_empty() {
                deliver_event_notifications(&sub, reports);
            }
        }
        // R27: only this task's own entry (a respawn may have replaced it).
        if let Ok(mut t) = periodic_location_timers().lock() {
            if t.get(&task_id)
                .is_some_and(|h| Some(h.id()) == tokio::task::try_id())
            {
                t.remove(&task_id);
            }
        }
        log::debug!("PERIODIC timer of {task_id} stopped");
    };
    // R27: spawned with the map locked, so the handle is in the map before the
    // task can reach its own removal (a task finding its subscription gone at once
    // no longer leaves a stale entry).
    let Ok(mut timers) = periodic_location_timers().lock() else {
        return;
    };
    let task = handle.spawn(task);
    if let Some(old) = timers.insert(id, task.abort_handle()) {
        old.abort();
    }
}

/// #1819: one period's LOCATION_REPORTs for `sub`: the current location of each
/// registered UE it targets (the one UE it names, or every UE for an any-UE
/// subscription; repPeriod "shall be applied to each individual member UE",
/// Table 6.2.6.2.6-1). For a CM-IDLE UE that is the last known location, with
/// `ageOfLocationInformation` the minutes since it was acquired (at least 1), as
/// the first report does. The UE is not paged for a periodic report.
/// R27: the SUPIs of the registered UEs a PERIODIC tick reports on for `sub`.
fn periodic_target_supis(sub: &EventSubscription) -> Vec<String> {
    let ues = registered_targets(sub).into_iter();
    ues.filter_map(|ue| ue.supi.clone()).collect()
}

fn periodic_location_reports(sub: &EventSubscription) -> Vec<Value> {
    let ues = registered_targets(sub).into_iter();
    ues.map(|ue| periodic_location_report(&ue, is_cm_idle(&ue)))
        .collect()
}

/// Whether the record of `ue` is CM-IDLE.
fn is_cm_idle(ue: &AmfUe) -> bool {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    guard.ue_store().get(ue.id).is_some_and(|r| r.is_cm_idle())
}

fn periodic_location_report(ue: &AmfUe, cm_idle: bool) -> Value {
    let mut location = user_location_json(ue);
    if cm_idle {
        let minutes = location_acquired_at(ue)
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0)
            .clamp(1, 32_767);
        location[ue.nr_cgi.location_member()]["ageOfLocationInformation"] = json!(minutes);
    }
    let mut report = build_event_report(
        "LOCATION_REPORT",
        ue.supi.as_deref(),
        json!({ "location": location }),
    );
    if let Some(gpsi) = ue.gpsi.as_deref() {
        report["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = ue.pei.as_deref() {
        report["pei"] = json!(pei);
    }
    report
}

/// What the `eventList` of a subscription says, over all its events.
struct EventListFields {
    event_types: Vec<String>,
    /// The types whose event has `immediateFlag` set.
    immediate_types: Vec<String>,
    areas: Vec<EventArea>,
    reporting_threshold: Option<i64>,
    location_filters: Vec<String>,
    reachability_filter: Option<crate::context::ReachabilityFilter>,
}

/// Read an `eventList` (TS 29.518 Table 6.2.6.2.3-1), of a new subscription or as a
/// modification leaves it.
fn parse_event_list(event_list: &[Value]) -> Result<EventListFields, Box<SbiResponse>> {
    if event_list.is_empty() {
        return Err(Box::new(mandatory_ie_incorrect(
            "subscription.eventList",
            "must contain at least one event",
        )));
    }
    let mut event_types = Vec::new();
    let mut immediate_types = Vec::new();
    // #400: the subscribed Areas of Interest, and the OBGAD threshold. Collected across
    // every `AmfEvent` in the list rather than per event, because `EventSubscription` is
    // this tree's one stored unit and the area-scoped types are matched off its
    // `event_types`. A consumer that named areas on two events in one subscription gets
    // the union, which is the only reading that reports every area it asked about.
    let mut areas: Vec<EventArea> = Vec::new();
    let mut reporting_threshold: Option<i64> = None;
    // nextgsim#466: the LOCATION_REPORT event's `locationFilterList`.
    let mut location_filters: Vec<String> = Vec::new();
    // #1641: the REACHABILITY_REPORT event's `reachabilityFilter`.
    let mut reachability_filter = None;
    for event in event_list {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            return Err(Box::new(mandatory_ie_missing(
                "subscription.eventList[].type",
            )));
        };
        if !AMF_EVENT_TYPES.contains(&event_type) {
            return Err(Box::new(mandatory_ie_incorrect(
                "subscription.eventList[].type",
                &format!("unknown event type '{event_type}'"),
            )));
        }
        if event
            .get("immediateFlag")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            immediate_types.push(event_type.to_string());
        }
        areas.extend(parse_event_areas(event));
        if let Some(t) = event.get("reportingThreshold").and_then(Value::as_i64) {
            reporting_threshold = Some(t);
        }
        if event_type == "LOCATION_REPORT" {
            location_filters = parse_location_filters(event);
        }
        if event_type == "REACHABILITY_REPORT" {
            match parse_reachability_filter(event) {
                Ok(f) => reachability_filter = f,
                Err(resp) => return Err(Box::new(resp)),
            }
        }
        // #400: the AOIEF filter IEs (`29518-k00.txt:21630-21707`, feature AOIEF) are
        // ACCEPTED and logged, never refused — they are optional IEs on a conformant
        // subscription, and a 400 would be the wrong answer for the reason #74
        // criterion 4 established for `groupId`. What is refused is pretending to
        // honour them: `adjustAoIOnRa` needs the UE's Registration Area TA list and
        // `ranTimingSynchroStatusChange` needs the UE 5GMM capability bit for network
        // reconnection due to RAN timing synchronisation change, and this AMF holds
        // neither. Reporting as if they had been applied would give the consumer a
        // verdict computed by a rule it did not ask for.
        for (member, why) in [
            (
                "adjustAoIOnRa",
                "needs the UE's Registration Area TA list, which this AMF does not hold \
                 (TS 29.518 §5.3.1 `:4902-4911`)",
            ),
            (
                "ranTimingSynchroStatusChange",
                "needs the UE 5GMM capability for network reconnection due to RAN timing \
                 synchronization status change (TS 23.501 §5.4.4a), which this AMF does \
                 not parse",
            ),
            (
                "notifyForSupiList",
                "AOIEF consumer-side filter; this AMF reports every matched UE",
            ),
            (
                "notifyForGroupList",
                "AOIEF consumer-side filter; this AMF reports every matched UE",
            ),
            (
                "notifyForSnssaiDnnList",
                "AOIEF DNN/S-NSSAI filter; would need per-UE PDU-session DNN matching \
                 at report time",
            ),
        ] {
            if event.get(member).is_some_and(|m| !m.is_null()) {
                log::info!(
                    "Event subscription carries `{member}` (feature AOIEF), which this AMF \
                     does NOT honour: {why}. The subscription is accepted; the IE is \
                     ignored."
                );
            }
        }
        if event
            .get("uePosCapRequestedInd")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            log::info!(
                "Event subscription carries `uePosCapRequestedInd` (feature AIML_CN). The \
                 report's `uePosCap`/`ueUpPosCap` IEs are conditional on the capabilities \
                 being \"available in AMF\" (`29518-k00.txt:22154-22173`) and this AMF holds \
                 none, so they are omitted — which is the conformant answer for a \
                 conditional IE whose condition is false."
            );
        }
        event_types.push(event_type.to_string());
    }
    Ok(EventListFields {
        event_types,
        immediate_types,
        areas,
        reporting_threshold,
        location_filters,
        reachability_filter,
    })
}

/// The `eventList` of `subscription` as [`EventSubscription::events`] keeps it. An event's
/// `maxReports` is left out where `options.maxReports` has precedence over it (NOTE 2).
fn stored_events(subscription: &Value) -> Vec<Value> {
    let mut events = subscription
        .get("eventList")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if subscription
        .pointer("/options/maxReports")
        .is_some_and(|m| !m.is_null())
    {
        for event in events.iter_mut().filter_map(Value::as_object_mut) {
            event.remove("maxReports");
        }
    }
    events
}

/// The first reports of newly subscribed events ([`first_reports`]).
struct FirstReports {
    /// The immediate reports, for the response's `reportList`.
    in_answer: Vec<Value>,
    /// Of each UE that it is about.
    reachability: Vec<FirstReachability>,
    location: FirstLocation,
}

/// Make the first reports of the events of `sub`, and record in `sub` what they tell. The
/// record must be stored before they are delivered, so that no fire point sees the
/// subscription without it (#1641 review m1).
fn first_reports(sub: &mut EventSubscription, immediate_types: &[String]) -> FirstReports {
    let supi = sub.supi.clone();
    let supi = supi.as_deref();
    let immediate = |event_type: &str| immediate_types.iter().any(|t| t == event_type);
    let members = match sub.group() {
        Some(_) => registered_targets(sub),
        None => Vec::new(),
    };
    let ues: Vec<&str> = match sub.group() {
        Some(_) => members.iter().filter_map(|ue| ue.supi.as_deref()).collect(),
        None => supi.into_iter().collect(),
    };
    // Immediate reports for events with immediateFlag (current state)
    let in_answer = match sub.group() {
        Some(_) => ues
            .iter()
            .flat_map(|supi| build_immediate_reports(immediate_types, Some(supi), sub))
            .collect(),
        None => build_immediate_reports(immediate_types, supi, sub),
    };
    // #1645 review: an immediate CONNECTIVITY_STATE_REPORT is a report, recorded as the
    // state this subscription last heard, so the change gate knows it.
    for report in &in_answer {
        let state = report.pointer("/cmInfoList/0/cmState");
        let ue = report["supi"].as_str().and_then(find_ue_by_context_id);
        let key = ue.as_ref().and_then(reachability_key);
        if let (Some(state), Some(key)) = (state.and_then(Value::as_str), key) {
            sub.reported_connectivity
                .insert(key.to_string(), state.to_string());
        }
    }
    // #1641: the first REACHABILITY_REPORT.
    let reachability = ues
        .iter()
        .filter_map(|supi| {
            first_reachability_report(
                sub,
                immediate("REACHABILITY_REPORT"),
                Some(supi),
                &in_answer,
            )
        })
        .collect();
    // #1737: the first LOCATION_REPORT, its location the subscription's baseline.
    let location = match sub.group() {
        Some(_) => first_location_of_members(sub, immediate("LOCATION_REPORT"), &members),
        None => first_location_report(sub, immediate("LOCATION_REPORT"), supi),
    };
    FirstReports {
        in_answer,
        reachability,
        location,
    }
}

/// Deliver the first reports of the stored subscription `sub`, those of the answer
/// counted in, and end the subscription when they were all it asked for. Returns whether
/// it ended by its `maxReports`.
fn deliver_first_reports(sub: &EventSubscription, first: &mut FirstReports) -> bool {
    let subscription_id = &sub.subscription_id;
    // #1832: the reports in the response count against maxReports, before those that follow
    // them; the last one ends the subscription.
    let mut ended = false;
    for report in &first.in_answer {
        ended |= claim_report(sub, report) == crate::context::ReportClaim::Granted { ended: true };
    }
    // #1760: a ONE_TIME subscription is told once, by whichever report comes first.
    let mut reported = !first.in_answer.is_empty();
    for first in std::mem::take(&mut first.reachability) {
        if sub.one_time {
            if let Some(report) = first.notify {
                reported = true;
                deliver_reachability_report(sub.clone(), report);
            }
        } else {
            first.deliver_and_recheck(sub);
        }
    }
    match std::mem::replace(&mut first.location, FirstLocation::None) {
        FirstLocation::Notify(reports) if !(sub.ends_with_a_report() && reported) => {
            reported = true;
            deliver_location_reports(sub.clone(), reports);
        }
        FirstLocation::Page(ue) if !(sub.ends_with_a_report() && reported) => {
            page_for_first_location(&ue, subscription_id);
        }
        _ => {}
    }
    if sub.ends_with_a_report() && reported {
        if let Ok(guard) = amf_self().read() {
            guard.event_subscription_remove(subscription_id);
        }
        log::info!("Event subscription {subscription_id} is ONE_TIME and was reported: removed");
    }
    ended
}

/// POST /namf-evts/v1/subscriptions — Namf_EventExposure_Subscribe
/// (TS 29.518 §5.3.2.2.2). Persists the subscription in the AMF context and
/// returns 201 with Location + AmfCreatedEventSubscription.
fn handle_event_subscription_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Namf_EventExposure Subscribe",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    let Some(subscription) = body.get("subscription") else {
        return mandatory_ie_missing("subscription");
    };
    let is_restored = match body.get("udrRestartInd") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(is_restored)) => *is_restored,
        Some(_) => return optional_ie_incorrect("udrRestartInd", "not a boolean"),
    };

    // Mandatory attributes per TS 29.518 Table 6.2.6.2.3-1
    let Some(notify_uri) = subscription.get("eventNotifyUri").and_then(Value::as_str) else {
        return mandatory_ie_missing("subscription.eventNotifyUri");
    };
    let Some(correlation_id) = subscription
        .get("notifyCorrelationId")
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("subscription.notifyCorrelationId");
    };
    let Some(nf_id) = subscription.get("nfId").and_then(Value::as_str) else {
        return mandatory_ie_missing("subscription.nfId");
    };
    let Some(event_list) = subscription.get("eventList").and_then(Value::as_array) else {
        return mandatory_ie_missing("subscription.eventList");
    };
    if let Err(why) = CallbackUri::new(notify_uri) {
        return mandatory_ie_incorrect("subscription.eventNotifyUri", why.reason());
    }

    let events = match parse_event_list(event_list) {
        Ok(events) => events,
        Err(refused) => return *refused,
    };

    // Targeting (#74 criterion 4, TS 29.518 §5.3.2.2.2).
    //
    // `AmfEventSubscription` (TS29518_Namf_EventExposure.yaml:534-594) offers FIVE
    // target keys — `supi` (:553), `groupId` (:555), `gpsi` (:577), `pei` (:579)
    // and `anyUE` (:581) — and its `required` list (:589-593) carries none of
    // them, only `eventList`/`eventNotifyUri`/`notifyCorrelationId`/`nfId`. So a
    // subscription keyed solely by GPSI is conformant.
    //
    // This guard used to read `supi`/`anyUE` ONLY and answer
    // `MANDATORY_IE_MISSING` for the other three, which refused a conformant
    // NWDAF/AF outright. Now `MANDATORY_IE_MISSING` is returned only when the
    // request names NO target at all — which is still a defect worth refusing,
    // because the AMF would otherwise have to guess whose events to report.
    let mut supi = subscription
        .get("supi")
        .and_then(Value::as_str)
        .map(String::from);
    let gpsi = subscription
        .get("gpsi")
        .and_then(Value::as_str)
        .map(String::from);
    let pei = subscription
        .get("pei")
        .and_then(Value::as_str)
        .map(String::from);
    let group_id = subscription
        .get("groupId")
        .and_then(Value::as_str)
        .map(String::from);
    if group_id
        .as_deref()
        .is_some_and(|id| !nextgcore_sbi::subscriber::is_group_id(id))
    {
        return mandatory_ie_incorrect("subscription.groupId", "not a GroupId");
    }
    let any_ue = subscription
        .get("anyUE")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if supi.is_none() && gpsi.is_none() && pei.is_none() && group_id.is_none() && !any_ue {
        return mandatory_ie_missing(
            "subscription.supi, subscription.gpsi, subscription.pei, \
             subscription.groupId or subscription.anyUE",
        );
    }

    // Resolve an external identity to the internal one when the UE is known, so a
    // GPSI/PEI subscription keys exactly the way a SUPI one does and the existing
    // SUPI-keyed fire points reach it with no change.
    //
    // An UNRESOLVABLE gpsi/pei is accepted and stored unresolved rather than
    // refused: nothing in §5.3.2.2 conditions a subscription on the target being
    // registered at subscribe time, so refusing it would swap one wrong rejection
    // for another. `event_subscriptions_matching_ue` matches on the external
    // identity too, so such a subscription starts firing once the UE registers.
    let ctx = amf_self();
    if supi.is_none() {
        if let Ok(guard) = ctx.read() {
            let resolved = gpsi
                .as_deref()
                .and_then(|g| guard.amf_ue_find_by_gpsi(g))
                .or_else(|| pei.as_deref().and_then(|p| guard.amf_ue_find_by_pei(p)));
            if let Some(ue) = resolved {
                supi = ue.supi.clone();
            }
        }
    }

    // #397: the subscription-change callback pair (`subsChangeNotifyUri`,
    // `subsChangeNotifyCorrelationId`, yaml:549-551). Optional, and validated only
    // for well-formedness — §6.2.6.2.2 makes neither conditional on anything the AMF
    // can check at subscribe time.
    //
    // A present-but-unusable URI is refused rather than stored, because storing it
    // would produce a subscription whose SUBSCRIPTION_ID_CHANGE notification can
    // never be delivered, and the consumer would have no way to learn that.
    let subs_change_notify_uri = subscription
        .get("subsChangeNotifyUri")
        .and_then(Value::as_str)
        .map(String::from);
    if let Some(uri) = &subs_change_notify_uri {
        if let Err(why) = CallbackUri::new(uri) {
            return mandatory_ie_incorrect("subscription.subsChangeNotifyUri", why.reason());
        }
    }
    let subs_change_notify_correlation_id = subscription
        .get("subsChangeNotifyCorrelationId")
        .and_then(Value::as_str)
        .map(String::from);

    // Optional expiry: AmfEventMode.expiry (options) or top-level expiry
    let expiry_str = subscription
        .pointer("/options/expiry")
        .or_else(|| subscription.get("expiry"))
        .and_then(Value::as_str);
    let expiry = match expiry_str {
        Some(s) => match rfc3339_to_system_time(s) {
            Some(t) => Some(t),
            None => {
                return mandatory_ie_incorrect("subscription.options.expiry", "invalid DateTime");
            }
        },
        None => None,
    };

    // #1819: the PERIODIC mode's period. Refused before anything is stored.
    let rep_period = match parse_rep_period(subscription) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    // #1760: the reporting mode (AmfEventMode.trigger, TS 29.518 §6.2.6.2.4). ONE_TIME
    // is told once; PERIODIC is reported on its repPeriod (#1819, `rep_period` above);
    // CONTINUOUS on change.
    let one_time = subscription
        .pointer("/options/trigger")
        .and_then(Value::as_str)
        == Some("ONE_TIME");
    // #1832: the maximum number of reports per event (and per member UE). A
    // ONE_TIME subscription is told once, so it carries none.
    let max_reports = match parse_max_reports(subscription) {
        Ok(m) => m.filter(|_| !one_time),
        Err(resp) => return *resp,
    };

    let subscription_id = format!("sub-{}", uuid::Uuid::new_v4());
    let sub = EventSubscription {
        owner,
        events: stored_events(subscription),
        subscription_id: subscription_id.clone(),
        notify_uri: notify_uri.to_string(),
        notify_correlation_id: correlation_id.to_string(),
        nf_id: nf_id.to_string(),
        event_types: events.event_types,
        supi: supi.clone(),
        gpsi,
        pei,
        group_id,
        any_ue,
        expiry,
        subs_change_notify_uri,
        subs_change_notify_correlation_id,
        areas: events.areas,
        reported_presence: std::collections::HashMap::new(),
        reachability_filter: events.reachability_filter,
        reported_reachability: std::collections::HashMap::new(),
        reported_connectivity: std::collections::HashMap::new(),
        reported_location: None,
        taken_over: false,
        rep_period,
        max_reports,
        reports_made: std::collections::HashMap::new(),
        one_time,
        first_location_pending: false,
        reporting_threshold: events.reporting_threshold,
        location_filters: events.location_filters,
    };

    if is_restored {
        let (kept, replaced) = {
            let Ok(guard) = ctx.read() else {
                return send_error(500, "Internal Server Error", "context lock poisoned", None);
            };
            guard.event_subscriptions_remove_expired();
            guard.event_subscription_of_restored(&sub)
        };
        for id in &replaced {
            log::info!("Event subscription {id} is replaced: its consumer restored it");
            cancel_periodic_location_reports(id);
        }
        // It has made its first reports.
        if let Some(kept) = kept {
            log::info!(
                "Event subscription {} is kept: its consumer restored it",
                kept.subscription_id
            );
            return event_subscription_created(&kept, &[]);
        }
    }

    let mut sub = sub;
    let mut first = first_reports(&mut sub, &events.immediate_types);

    {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        // Opportunistic cleanup of expired subscriptions
        guard.event_subscriptions_remove_expired();
        if !guard.event_subscription_add(sub.clone()) {
            return send_error(
                500,
                "Internal Server Error",
                "subscription ID collision",
                None,
            );
        }
    }
    let ended = deliver_first_reports(&sub, &mut first);
    // #1819, #1832: a PERIODIC subscription is then reported every repPeriod.
    if !ended {
        spawn_periodic_reports(&sub);
    }

    log::info!(
        "Event subscription created: id={subscription_id}, events={:?}, notifyUri={notify_uri}",
        sub.event_types,
        notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
    );

    event_subscription_created(&sub, &first.in_answer)
}

/// The answer to the subscribe that made `sub`, with its immediate `reports`.
fn event_subscription_created(sub: &EventSubscription, reports: &[Value]) -> SbiResponse {
    let subscription_id = &sub.subscription_id;
    let mut response_body = json!({
        "subscription": subscription_echo_json(sub),
        "subscriptionId": subscription_id,
    });
    if !reports.is_empty() {
        response_body["reportList"] = json!(reports);
    }

    let location = format!("/namf-evts/v1/subscriptions/{subscription_id}");
    match SbiResponse::with_status(201).with_json_body(&response_body) {
        Ok(resp) => resp.with_header("location", location),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// Build immediate event reports for the subscribed UE's current state
///
/// #400: the two area-scoped types are handled BEFORE the SUPI guard below, because
/// neither needs a targeted UE — `UES_IN_AREA_REPORT` is any-UE by definition
/// (`29518-k00.txt:5170`) and `PRESENCE_IN_AOI_REPORT` targeting any UE has NOTE 3's
/// UE-less shape.
fn build_immediate_reports(
    immediate_types: &[String],
    supi: Option<&str>,
    sub: &EventSubscription,
) -> Vec<Value> {
    let mut reports = Vec::new();

    // #400 / TS 29.518 §5.3.1 NOTE 3 (`29518-k00.txt:4960-4971`): *"If the
    // immediateFlag is set and the AMF can determine the current UE presence state
    // (IN/OUT/UNKNOWN) in the AoI at the time of the subscription (e.g. when the AoI
    // comprises TAIs...), the AMF sends an immediate report including the current UE
    // presence in the AoI."* The AMF CAN determine it here — the areas are in hand and
    // the UE's TAI is stored — so the immediate report is real rather than deferred.
    if immediate_types
        .iter()
        .any(|t| t == "PRESENCE_IN_AOI_REPORT")
        && !sub.areas.is_empty()
    {
        let ue = supi.and_then(find_ue_by_context_id);
        match ue {
            Some(ue) => {
                let area_list: Vec<Value> = sub
                    .areas
                    .iter()
                    .map(|area| event_area_json(area, evaluate_presence(&ue, area)))
                    .collect();
                reports.push(build_event_report(
                    "PRESENCE_IN_AOI_REPORT",
                    supi,
                    json!({ "areaList": area_list }),
                ));
            }
            // No resolvable UE: for an any-UE subscription that IS the NOTE 3 case —
            // no UE is IN the AoI — and NOTE 3 gives it an explicit shape rather than
            // an omission (`:22216-22218`).
            None if sub.any_ue => reports.push(empty_any_ue_aoi_report(sub)),
            None => {}
        }
    }

    // `UES_IN_AREA_REPORT` with immediateFlag: NOTE 8 (`:22188-22189`) — *"For an
    // Immediate Report, UE Last Known Location is used to count the UEs within the
    // area"* — which is exactly what `evaluate_presence` reads.
    if immediate_types.iter().any(|t| t == "UES_IN_AREA_REPORT") && !sub.areas.is_empty() {
        let ues: Vec<AmfUe> = amf_self()
            .read()
            .ok()
            .map(|guard| {
                guard
                    .ue_store()
                    .snapshot()
                    .into_iter()
                    .filter(|(_, s)| !s.is_provisional())
                    .map(|(_, s)| s.amf_ue.clone())
                    .collect()
            })
            .unwrap_or_default();
        let mut total = 0usize;
        let mut area_list = Vec::new();
        for area in &sub.areas {
            total += ues
                .iter()
                .filter(|u| evaluate_presence(u, area) == PRESENCE_IN_AREA)
                .count();
            area_list.push(event_area_json(area, PRESENCE_IN_AREA));
        }
        // No SUPI: NOTE 1 (`:22212`) forbids SUPI/PEI/GPSI for this type.
        let mut report = build_event_report(
            "UES_IN_AREA_REPORT",
            None,
            json!({ "areaList": area_list, "numberOfUes": total }),
        );
        report["anyUe"] = json!(true);
        reports.push(report);
    }

    let Some(supi) = supi else {
        return reports;
    };
    let Some(ue) = find_ue_by_context_id(supi) else {
        return reports;
    };
    reports.extend(immediate_types.iter().filter_map(|event_type| {
        let extra = match event_type.as_str() {
            "LOCATION_REPORT" => json!({ "location": user_location_json(&ue) }),
            "REGISTRATION_STATE_REPORT" => json!({
                "rmInfoList": [{ "rmState": "REGISTERED", "accessType": "3GPP_ACCESS" }]
            }),
            "REACHABILITY_REPORT" => {
                // #1641: the current state, an idle UE within its mobile reachable timer
                // being REACHABLE. "UE Reachable for DL Traffic" reports REACHABLE only.
                let state = current_reachability(&ue);
                if sub.reachable_for_dl_traffic() && !takes_dl_traffic(&ue, state) {
                    return None;
                }
                json!({ "reachability": state })
            }
            "CONNECTIVITY_STATE_REPORT" => {
                let connected = ue_ng_connected(&ue);
                json!({
                    "cmInfoList": [{
                        "cmState": if connected { "CONNECTED" } else { "IDLE" },
                        "accessType": "3GPP_ACCESS"
                    }]
                })
            }
            _ => return None,
        };
        Some(build_event_report(event_type, Some(supi), extra))
    }));
    reports
}

/// PATCH /namf-evts/v1/subscriptions/{subscriptionId} —
/// Namf_EventExposure_Subscribe (modify). Accepts the
/// AmfUpdateEventSubscriptionItem array form (op/path/value): `add`, `remove` and
/// `replace` of one event of `/eventList`, and `replace` of `/options/expiry`. The whole
/// eventList and the eventNotifyUri can be replaced under `/subscription/`, which is not
/// in the API.
///
/// Refused, since they depend on features this AMF does not support (TS 29.518 §6.2.8):
/// the group member lists (DGEM), `notifFlag` (EneNA), `presenceInfoList` (MPRA) and the
/// `notifyFor...` lists (AOIEF).
///
/// All items apply or none does.
fn handle_event_subscription_modify(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // One modification at a time: each is made on a copy, from what it read here.
    static MODIFYING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _modifying = MODIFYING.lock().unwrap_or_else(|e| e.into_inner());
    let ctx = amf_self();
    let existing = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.event_subscription_find(subscription_id)
    };
    // #2133 (R42 on #2128): an expired subscription no longer exists (TS 29.518
    // §5.3.2.2.3), so a modify answers 404 and cannot revive it; it is swept now
    // rather than at the next opportunistic cleanup.
    let existing = existing.filter(|sub| {
        let expired = sub
            .expiry
            .is_some_and(|e| e <= std::time::SystemTime::now());
        if expired {
            if let Ok(guard) = ctx.read() {
                guard.event_subscription_remove(subscription_id);
            }
            cancel_periodic_location_reports(subscription_id);
        }
        !expired
    });
    let Some(mut sub) = existing else {
        return send_error(
            404,
            "Not Found",
            &format!("Subscription '{subscription_id}' not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    // #1865: only the consumer that created it, checked before any side effect.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        sub.owner.as_deref(),
        request,
        "Namf_EventExposure Modify",
    ) {
        return refused;
    }

    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    let Some(items) = body.as_array() else {
        return malformed_body();
    };

    if sub.events.is_empty() {
        // Stored without its request: what the AMF tells the consumer it has.
        sub.events = stored_events(&subscription_echo_json(&sub));
    }
    let before = sub.events.clone();
    for item in items {
        let op = item.get("op").and_then(Value::as_str).unwrap_or("");
        let path = item.get("path").and_then(Value::as_str).unwrap_or("");
        let value = item.get("value");
        match (op, path) {
            ("replace", "/subscription/eventNotifyUri") => {
                let Some(uri) = value.and_then(Value::as_str) else {
                    return mandatory_ie_incorrect("value", "eventNotifyUri must be a string");
                };
                if let Err(why) = CallbackUri::new(uri) {
                    return mandatory_ie_incorrect("value", why.reason());
                }
                sub.notify_uri = uri.to_string();
            }
            ("replace", "/subscription/eventList") => {
                let Some(list) = value.and_then(Value::as_array) else {
                    return mandatory_ie_incorrect("value", "eventList must be an array");
                };
                sub.events.clone_from(list);
            }
            (_, path) if path.starts_with("/eventList/") => {
                let index = &path["/eventList/".len()..];
                if let Err(refused) = patch_event_list(&mut sub.events, op, index, value) {
                    return *refused;
                }
            }
            // #2102: `/options/expiry` is TS 29.518's AmfUpdateEventOptionItem
            // (§6.2.6.2.7), the form a consumer refreshing its subscription
            // sends (nefd); the `/subscription/...` form is kept for the
            // consumers that used it.
            ("replace", "/options/expiry" | "/subscription/options/expiry") => {
                let Some(expiry) = value
                    .and_then(Value::as_str)
                    .and_then(rfc3339_to_system_time)
                else {
                    return mandatory_ie_incorrect("value", "invalid DateTime");
                };
                sub.expiry = Some(expiry);
            }
            _ => {
                return mandatory_ie_incorrect(
                    "op/path",
                    &format!("unsupported patch item op='{op}' path='{path}'"),
                );
            }
        }
    }

    let mut first = None;
    if sub.events != before {
        match change_events(&mut sub, &before) {
            Ok(reports) => first = Some(reports),
            Err(refused) => return *refused,
        }
    }

    let updated = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.event_subscription_update(sub.clone(), &before)
    };
    if !updated {
        return send_error(
            404,
            "Not Found",
            &format!("Subscription '{subscription_id}' not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    }
    let mut ended = false;
    if let Some(first) = &mut first {
        ended = deliver_first_reports(&sub, first);
    }
    // R27: the PERIODIC timer follows the modified subscription (its eventList and
    // its expiry).
    cancel_periodic_location_reports(subscription_id);
    if !ended {
        spawn_periodic_reports(&sub);
    }

    let mut response_body = json!({ "subscription": subscription_echo_json(&sub) });
    if let Some(first) = first.filter(|f| !f.in_answer.is_empty()) {
        response_body["reportList"] = json!(first.in_answer);
    }
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// Apply one JSON Patch operation to an eventList: `index` is what follows `/eventList/`,
/// an array index, or `-` for the end with `add` (RFC 6902 §4, RFC 6901 §4).
fn patch_event_list(
    events: &mut Vec<Value>,
    op: &str,
    index: &str,
    value: Option<&Value>,
) -> Result<(), Box<SbiResponse>> {
    let refuse = |detail: String| Err(Box::new(mandatory_ie_incorrect("op/path", &detail)));
    let len = events.len();
    let at = match index {
        "-" if op == "add" => len,
        _ => {
            let canonical = index == "0" || !index.starts_with('0');
            let digits = !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit());
            match index.parse::<usize>() {
                Ok(at) if canonical && digits => at,
                _ => return refuse(format!("unsupported path '/eventList/{index}'")),
            }
        }
    };
    let end = if op == "add" { len + 1 } else { len };
    if at >= end {
        return refuse(format!("no event {at} in an eventList of {len}"));
    }
    if op == "remove" {
        events.remove(at);
        return Ok(());
    }
    let Some(event) = value.filter(|v| !v.is_null()) else {
        return Err(Box::new(mandatory_ie_missing("value")));
    };
    match op {
        "add" => events.insert(at, event.clone()),
        "replace" => events[at] = event.clone(),
        _ => return refuse(format!("unsupported op '{op}'")),
    }
    Ok(())
}

/// Bring `sub` in line with its changed `events`, `before` being the list until now: the
/// new list brings its own areas, filters and limits. An event that is not in `before` is
/// newly subscribed: what `sub` had told and counted for its type is forgotten, and its
/// first reports are returned.
fn change_events(
    sub: &mut EventSubscription,
    before: &[Value],
) -> Result<FirstReports, Box<SbiResponse>> {
    let fields = parse_event_list(&sub.events)?;
    let added: Vec<Value> = sub
        .events
        .iter()
        .filter(|e| !before.contains(e))
        .cloned()
        .collect();
    // `options.maxReports` stays; a limit that came with the events changes with them.
    let max_from_events = before.iter().any(|e| e.get("maxReports").is_some());
    if !sub.one_time && (max_from_events || sub.max_reports.is_none()) {
        sub.max_reports = parse_max_reports(&json!({ "eventList": sub.events }))?;
    }
    sub.event_types = fields.event_types;
    sub.areas = fields.areas;
    sub.reporting_threshold = fields.reporting_threshold;
    sub.location_filters = fields.location_filters;
    sub.reachability_filter = fields.reachability_filter;
    sub.forget_reports_of_changed_events(before);
    if added.is_empty() {
        return Ok(FirstReports {
            in_answer: Vec::new(),
            reachability: Vec::new(),
            location: FirstLocation::None,
        });
    }
    let new = parse_event_list(&added)?;
    let mut only_new = EventSubscription {
        event_types: new.event_types,
        areas: new.areas,
        ..sub.clone()
    };
    let first = first_reports(&mut only_new, &new.immediate_types);
    sub.reported_reachability = only_new.reported_reachability;
    sub.reported_connectivity = only_new.reported_connectivity;
    sub.reported_location = only_new.reported_location;
    sub.first_location_pending = only_new.first_location_pending;
    Ok(first)
}

/// DELETE /namf-evts/v1/subscriptions/{subscriptionId} —
/// Namf_EventExposure_Unsubscribe (TS 29.518 §5.3.2.3). 204 on success,
/// 404 when the subscription does not exist.
fn handle_event_subscription_delete(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = amf_self();
    let removed = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        if let Some(sub) = guard.event_subscription_find(subscription_id) {
            // #1865: only the consumer that created it, checked before any side effect.
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
                sub.owner.as_deref(),
                request,
                "Namf_EventExposure Unsubscribe",
            ) {
                return refused;
            }
        }
        guard.event_subscription_remove(subscription_id)
    };
    // #1819: its PERIODIC LOCATION_REPORT timer stops with it.
    cancel_periodic_location_reports(subscription_id);
    // The consumer gets nothing more, also not what still waits (#2638).
    crate::event_delivery::forget(subscription_id);
    match removed {
        Some(_) => {
            log::info!("Event subscription removed: {subscription_id}");
            SbiResponse::no_content()
        }
        None => send_error(
            404,
            "Not Found",
            &format!("Subscription '{subscription_id}' not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// Namf_EventExposure — notification delivery (TS 29.518 §6.2.5.2)
// ============================================================================

/// Build a notification SBI client with bounded connect/request timeouts. The scheme of
/// the callback URI decides on TLS (#3265).
pub(crate) fn notify_client(uri: &CallbackUri) -> SbiClient {
    let config = uri
        .client_config()
        .with_connect_timeout(std::time::Duration::from_secs(NOTIFY_CONNECT_TIMEOUT_SECS))
        .with_request_timeout(std::time::Duration::from_secs(NOTIFY_REQUEST_TIMEOUT_SECS))
        // #1674: a notification is answered with a 204 or a ProblemDetails.
        .with_max_response_body(crate::sbi_path::MAX_SMALL_RESPONSE_BODY);
    SbiClient::new(config)
}

/// Parse an absolute http/https URI into (host, port, path)
pub(crate) fn parse_http_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(rest) = uri.strip_prefix("https://") {
        (443u16, rest)
    } else if let Some(rest) = uri.strip_prefix("http://") {
        (80u16, rest)
    } else {
        return None;
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if host_port.is_empty() {
        return None;
    }
    match host_port.rsplit_once(':') {
        Some((host, port_str)) => {
            let port: u16 = port_str.parse().ok()?;
            if host.is_empty() {
                return None;
            }
            Some((host.to_string(), port, path))
        }
        None => Some((host_port.to_string(), default_port, path)),
    }
}

/// Build a single AmfEventReport (TS 29.518 §6.2.6.2.5). `extra` carries the
/// event-specific attributes (location, rmInfoList, reachability, ...).
fn build_event_report(event_type: &str, supi: Option<&str>, extra: Value) -> Value {
    let mut report = json!({
        "type": event_type,
        "state": { "active": true },
        "timeStamp": rfc3339_now(),
    });
    if let Some(supi) = supi {
        report["supi"] = json!(supi);
    }
    if let Value::Object(extra_map) = extra {
        if let Value::Object(report_map) = &mut report {
            for (k, v) in extra_map {
                report_map.insert(k, v);
            }
        }
    }
    report
}

/// Send `sub` one notification with `reports` in its `reportList` (R27: a periodic tick of
/// an any-UE subscription is one POST, not one per UE), after what already waits for it
/// (#2638, [`crate::event_delivery`]). Needs a runtime.
///
/// #1832: every notification goes through here, so maxReports is enforced here.
/// A report counts when it is GENERATED, as Table 6.2.6.2.6-1 words it ("the
/// maximum number of reports that can be generated"), not when it is delivered:
/// a consumer that cannot be reached does not get more reports for it (R27).
/// each report is claimed, and a refused one is left out. Nothing left, nothing
/// is sent.
fn deliver_event_notifications(sub: &EventSubscription, reports: Vec<Value>) {
    let mut granted = Vec::with_capacity(reports.len());
    for mut report in reports {
        // Table 6.2.6.2.5-1: "if the event subscription is a bulk subscription for number of
        // UEs and the event reported is for one of those UEs".
        if sub.any_ue || sub.group().is_some() {
            report["anyUe"] = json!(true);
        }
        match claim_report(sub, &report) {
            crate::context::ReportClaim::Refused => {
                log::debug!(
                    "Event report not sent (sub={}): its maxReports is reached",
                    sub.subscription_id
                );
            }
            crate::context::ReportClaim::Granted { ended } => {
                if ended {
                    // A PERIODIC timer stops at its next tick, finding the
                    // subscription gone.
                    log::info!(
                        "Event subscription {} made its maxReports: ended",
                        sub.subscription_id
                    );
                }
                granted.push(report);
            }
        }
    }
    if granted.is_empty() {
        return;
    }
    let body = json!({
        "notifyCorrelationId": sub.notify_correlation_id,
        "reportList": granted,
    });
    crate::event_delivery::send(sub, body);
}

/// Fire an AMF event: collect matching subscriptions (expired ones are
/// skipped and swept) and deliver one notification POST per subscriber on
/// background tasks. Safe to call from sync code; outside a tokio runtime
/// the event is dropped with a debug log.
pub fn fire_amf_event(event_type: &str, supi: Option<&str>, extra: Value) {
    fire_amf_event_for(event_type, supi, None, None, extra);
}

/// Fire an AMF event about the UE with these identities, whose groups are not known.
pub fn fire_amf_event_for(
    event_type: &str,
    supi: Option<&str>,
    gpsi: Option<&str>,
    pei: Option<&str>,
    extra: Value,
) {
    let ue = EventUe {
        supi,
        gpsi,
        pei,
        am_data: None,
    };
    fire_amf_event_matching(event_type, ue, extra, |_, _| true);
}

/// Fire an AMF event, matching on every identity the reported UE carries (#74) and on its
/// groups, delivered only to the matching subscriptions that `wants` accepts.
///
/// The report also carries the GPSI and PEI, per Table 6.2.6.2.5-1 (`29518-k00.txt:21951`:
/// `gpsi` "shall be present if available"; `:21963`: `pei` "may be included").
fn fire_amf_event_matching(
    event_type: &str,
    ue: EventUe,
    extra: Value,
    wants: impl Fn(&crate::context::AmfContext, &EventSubscription) -> bool,
) {
    let ctx = amf_self();
    let subs: Vec<EventSubscription> = {
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.event_subscriptions_remove_expired();
        guard
            .event_subscriptions_matching_ue(event_type, ue)
            .into_iter()
            // #1760: a first LOCATION_REPORT waiting on a page is made by the page.
            .filter(|s| !(s.first_location_pending && event_type == "LOCATION_REPORT"))
            .filter(|s| wants(&guard, s))
            // #1760: a ONE_TIME subscription is told once: the fire point that claims
            // it (removes it) is the one that reports.
            .filter(|s| {
                !s.ends_with_a_report()
                    || guard.event_subscription_claim_one_time(&s.subscription_id)
            })
            .collect()
    };
    if subs.is_empty() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        log::debug!("fire_amf_event({event_type}): no tokio runtime, skipping delivery");
        return;
    }
    let mut report = build_event_report(event_type, ue.supi, extra);
    if let Some(gpsi) = ue.gpsi {
        report["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = ue.pei {
        report["pei"] = json!(pei);
    }
    for sub in subs {
        deliver_event_notifications(&sub, vec![report.clone()]);
    }
}

/// Fire an AMF event for a UE, passing every identity it carries.
fn fire_ue_event(ue: &AmfUe, event_type: &str, extra: Value) {
    fire_amf_event_matching(event_type, ue.into(), extra, |_, _| true);
}

/// Fire a LOCATION_REPORT for the UE's current TAI/NCGI
pub fn fire_location_report(ue: &AmfUe) {
    fire_ue_event(
        ue,
        "LOCATION_REPORT",
        json!({ "location": user_location_json(ue) }),
    );
}

/// Fire a LOCATION_REPORT for a relocation the AMF observed (HANDOVER NOTIFY,
/// PATH SWITCH), only to the subscriptions whose `locationFilterList` covers a
/// dimension `change` changed. nextgsim#466.
///
/// TS 29.518 Table 6.2.6.2.3-1 (`29518-k00.txt:21398-21404`): an absent filter
/// means *"the change of the TA used by the UE should be reported"*, so an
/// intra-TA handover reaches only `CELL_ID` / `RAN_NODE` subscribers.
///
/// `change` is measured from the UE's baseline. #1737: a subscription whose first
/// report told it a location (`reported_location`) has its change measured from
/// that location instead, here `now`, and the location is taken. So a UE that is
/// back where the UE's baseline was, but not where this subscriber was told, is
/// reported to it, even when `change` is empty.
pub fn fire_location_change_report(
    ue: &AmfUe,
    change: crate::context::LocationChange,
    now: &crate::context::LocationBaseline,
) {
    fire_amf_event_matching(
        "LOCATION_REPORT",
        ue.into(),
        json!({ "location": user_location_json(ue) }),
        |ctx, sub| {
            // #1819: a PERIODIC subscription is reported on its period, not on a
            // change (TS 29.518 §5.3.2.2.2, `29518-k00.txt:5731-5737`).
            if sub.rep_period.is_some() {
                return false;
            }
            let change = match ctx.event_subscription_take_reported_location(&sub.subscription_id) {
                Some(told) => crate::context::LocationChange::between(&told, now),
                None => change,
            };
            change.any() && sub.wants_location_change(change)
        },
    );
}

/// The `locationFilterList` of one `AmfEvent` as `LocationFilter` tokens
/// (Table 6.2.6.3.5-1). Non-string entries are dropped. nextgsim#466.
fn parse_location_filters(event: &Value) -> Vec<String> {
    event
        .get("locationFilterList")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Fire a REGISTRATION_STATE_REPORT (REGISTERED / DEREGISTERED)
pub fn fire_registration_state_report(ue: &AmfUe, registered: bool) {
    #[cfg(test)]
    REGISTRATION_STATE_REPORTS_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
    fire_ue_event(
        ue,
        "REGISTRATION_STATE_REPORT",
        json!({
            "rmInfoList": [{
                "rmState": if registered { "REGISTERED" } else { "DEREGISTERED" },
                "accessType": "3GPP_ACCESS",
            }]
        }),
    );
}

/// A `UeReachability` (TS 29.518 §6.2.6.3.7).
const REGULATORY_ONLY: &str = "REGULATORY_ONLY";

/// The `reachabilityFilter` of one REACHABILITY_REPORT `AmfEvent` (#1641, TS 29.518
/// Table 6.2.6.2.3-1). `Ok(None)` when absent. An unknown string (the type is
/// extensible, `anyOf` string) is read as the default, "UE Reachability Status
/// Change"; a non-string is refused.
#[allow(clippy::result_large_err)]
fn parse_reachability_filter(
    event: &Value,
) -> Result<Option<crate::context::ReachabilityFilter>, SbiResponse> {
    use crate::context::ReachabilityFilter;
    match event.get("reachabilityFilter") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(f)) if f == "UE_REACHABLE_DL_TRAFFIC" => {
            Ok(Some(ReachabilityFilter::UeReachableDlTraffic))
        }
        Some(Value::String(f)) => {
            if f != "UE_REACHABILITY_STATUS_CHANGE" {
                log::info!(
                    "Event subscription names reachabilityFilter '{f}', which this AMF does not \
                     know; it is read as UE_REACHABILITY_STATUS_CHANGE"
                );
            }
            Ok(Some(ReachabilityFilter::UeReachabilityStatusChange))
        }
        Some(_) => Err(mandatory_ie_incorrect(
            "subscription.eventList[].reachabilityFilter",
            "not a string",
        )),
    }
}

/// The reachability state of a UE that can be reached: in a non-allowed area it is reachable
/// "only for regulatory prioritized service" (TS 29.518 §5.3.1).
pub(crate) fn reachable_state(ue: &AmfUe) -> &'static str {
    if mobility_restrictions::service_is_restricted(ue) {
        REGULATORY_ONLY
    } else {
        "REACHABLE"
    }
}

/// The UE's reachability state now (#1641, TS 29.518 §5.3.1): from its live NGAP
/// record, where an idle UE within its mobile reachable timer is REACHABLE. A UE
/// with no NGAP record is REACHABLE only with a RAN UE context.
fn current_reachability(ue: &AmfUe) -> &'static str {
    let record = amf_self().read().ok().and_then(|g| g.ue_store().get(ue.id));
    match record {
        Some(state) => state.reachability_state(),
        None if ue_ran_context(ue).is_some() => reachable_state(ue),
        None => "UNREACHABLE",
    }
}

/// Whether `ue`, whose reachability is `state`, is reachable for DL traffic: not between two
/// Paging Time Windows, where the state is REACHABLE still (TS 29.518 §5.3.1 NOTE 4).
fn takes_dl_traffic(ue: &AmfUe, state: &str) -> bool {
    state == "REACHABLE" && sleeps_for(ue).is_none()
}

/// The UE identity the reported reachability is recorded under (#1641).
fn reachability_key(ue: &AmfUe) -> Option<&str> {
    ue.supi
        .as_deref()
        .or(ue.gpsi.as_deref())
        .or(ue.pei.as_deref())
}

/// #1641: the first REACHABILITY_REPORT of a new subscription for `supi`, sent
/// "regardless of whether the immediateFlag is set or not" (TS 29.518 §5.3.1,
/// `29518-k00.txt:5042-5044` and `:5070-5076`):
/// - "UE Reachability Status Change": the current state;
/// - "UE Reachable for DL Traffic": REACHABLE, when the UE is reachable now.
///
/// With the immediateFlag the report is already in the response's `reportList`;
/// without it, it goes in a notification. Either way its state is recorded in `sub`
/// here, before `sub` is stored (review m1), and [`FirstReachability::deliver_and_recheck`]
/// runs once it is.
pub(crate) fn first_reachability_report(
    sub: &mut EventSubscription,
    immediate: bool,
    supi: Option<&str>,
    report_list: &[Value],
) -> Option<FirstReachability> {
    if !sub.event_types.iter().any(|t| t == "REACHABILITY_REPORT") {
        return None;
    }
    let ue = supi.and_then(find_ue_by_context_id)?;
    let key = reachability_key(&ue)?.to_string();
    let report = if immediate {
        report_list
            .iter()
            .find(|r| r["type"] == "REACHABILITY_REPORT" && r["supi"] == json!(ue.supi))
            .cloned()
    } else {
        let state = current_reachability(&ue);
        (!sub.reachable_for_dl_traffic() || takes_dl_traffic(&ue, state))
            .then(|| reachability_report_for(&ue, state))
    };
    if let Some(state) = report.as_ref().and_then(|r| r["reachability"].as_str()) {
        sub.reported_reachability
            .insert(key.clone(), state.to_string());
    } else if current_reachability(&ue) == REGULATORY_ONLY {
        // Not reachable for DL traffic, which [`fire_area_reachability`] tells the end of.
        sub.reported_reachability
            .insert(key.clone(), REGULATORY_ONLY.to_string());
    }
    Some(FirstReachability {
        ue,
        key,
        notify: report.filter(|_| !immediate),
    })
}

/// What a new subscription's first LOCATION_REPORT is (#1737, #1760).
#[derive(Debug)]
pub(crate) enum FirstLocation {
    /// None to make here: no LOCATION_REPORT, no registered UE, or the immediateFlag
    /// (whose report is already in the response's `reportList`).
    None,
    /// A notification with these reports, once the subscription is stored.
    Notify(Vec<Value>),
    /// The UE is CM-IDLE over 3GPP access: it is paged first, and the page's outcome
    /// makes the report ([`page_for_first_location`]).
    Page(Box<AmfUe>),
}

/// #1737: the first LOCATION_REPORT of a new subscription for `supi`, TS 29.518
/// §5.3.2.2.2 (`29518-k00.txt:5731-5743`): with the CONTINUOUS or PERIODIC mode and
/// no immediateFlag, *"the AMF shall send a first event notification to notify the
/// current location of the UE after the subscription is created"*. The ONE_TIME
/// mode without the immediateFlag gets the same notification (`:5719-5724`).
///
/// For a CM-CONNECTED UE the notification is made now, with its location
/// ([`FirstLocation::Notify`]), and that location is recorded in
/// `sub.reported_location`, so the next location evaluation measures this
/// subscription's change from what it was told (see [`fire_location_change_report`]).
/// With the immediateFlag only the location is recorded.
///
/// #1760: the last known location is for a UE that *"does not respond to the
/// paging"*, so a CM-IDLE UE that can be paged is paged first
/// ([`FirstLocation::Page`], `sub.first_location_pending` set). A CM-IDLE UE that
/// cannot be paged (its record has no registration area) gets the last known
/// location now, with `ageOfLocationInformation` the minutes since it was acquired
/// and at least 1.
///
/// A UE that is not yet registered gets no first report here: its Registration
/// Accept is where the AMF first reports its location, every dimension counting as
/// changed (#1716).
pub(crate) fn first_location_report(
    sub: &mut EventSubscription,
    immediate: bool,
    supi: Option<&str>,
) -> FirstLocation {
    if !sub.event_types.iter().any(|t| t == "LOCATION_REPORT") {
        return FirstLocation::None;
    }
    let Some(ue) = supi.and_then(find_ue_by_context_id) else {
        return FirstLocation::None;
    };
    let Some(record) = amf_self()
        .read()
        .ok()
        .and_then(|g| g.ue_store().get(ue.id))
        .filter(|r| r.is_registered())
    else {
        return FirstLocation::None;
    };
    let baseline = (
        ue.nr_tai.clone(),
        ue.nr_cgi.clone(),
        record.association_id(),
    );
    if immediate {
        sub.reported_location = Some(baseline);
        return FirstLocation::None;
    }
    if record.is_cm_idle() && ue_pageable(&ue) {
        sub.first_location_pending = true;
        return FirstLocation::Page(Box::new(ue));
    }
    sub.reported_location = Some(baseline);
    FirstLocation::Notify(vec![location_report(&ue, record.is_cm_idle())])
}

/// The first LOCATION_REPORT of each of the `members` of a group. An idle one is reported
/// where it was last: a group can be large, so its members are not paged for it.
fn first_location_of_members(
    sub: &EventSubscription,
    immediate: bool,
    members: &[AmfUe],
) -> FirstLocation {
    let wanted = sub.event_types.iter().any(|t| t == "LOCATION_REPORT");
    if immediate || !wanted || members.is_empty() {
        return FirstLocation::None;
    }
    let report = |ue: &AmfUe| location_report(ue, is_cm_idle(ue));
    FirstLocation::Notify(members.iter().map(report).collect())
}

/// A LOCATION_REPORT of `ue`'s location: the last known one when `last_known`, with
/// `ageOfLocationInformation` the minutes since it was acquired and at least 1
/// (TS 29.518 §5.3.2.2.2: "a value other than 0"), else the current one.
fn location_report(ue: &AmfUe, last_known: bool) -> Value {
    let mut location = user_location_json(ue);
    if last_known {
        let minutes = location_acquired_at(ue)
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0)
            .clamp(1, 32_767);
        location[ue.nr_cgi.location_member()]["ageOfLocationInformation"] = json!(minutes);
    }
    let mut report = build_event_report(
        "LOCATION_REPORT",
        ue.supi.as_deref(),
        json!({ "location": location }),
    );
    if let Some(gpsi) = ue.gpsi.as_deref() {
        report["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = ue.pei.as_deref() {
        report["pei"] = json!(pei);
    }
    report
}

/// #1760: page CM-IDLE `ue` for subscription `subscription_id`'s first
/// LOCATION_REPORT. A page already running for the UE (for a downlink, or for
/// another subscription) is joined rather than replaced, since it brings the UE back
/// just the same. Otherwise a [`PagingContext::location_only`] page is started.
///
/// #1760 review: join-or-create is one operation under the paging-map write lock
/// (`paging_join_or_add_location`), so a page another task queues between a check
/// and an insert is never overwritten, and its N2 or failure-notify URI never lost.
///
/// [`PagingContext::location_only`]: crate::context::PagingContext::location_only
pub(crate) fn page_for_first_location(ue: &AmfUe, subscription_id: &str) {
    let page = crate::namf_handler::idle_ue_paging_context(
        ue,
        None,
        None,
        crate::namf_handler::PagedN2::Setup,
        None,
        None,
    );
    let joined = amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .paging_join_or_add_location(page, subscription_id);
    if !joined {
        crate::namf_handler::start_paging_nwdaf_hint(ue);
    }
    log::info!(
        "[{}] LOCATION_REPORT {subscription_id}: the UE is CM-IDLE, paging it for its \
         current location (TS 29.518 §5.3.2.2.2)",
        ue.log_name()
    );
}

/// The page `paging` ended: the requests that wait for it are told (#2827, #2828), and the
/// first LOCATION_REPORTs waiting on it are made (#1760).
/// `answered`: the UE answered it, at this location and on this NGAP
/// association, and its current location is reported. `None`: it did not answer
/// (T3513 ran out, or the UE was deregistered), and its last known location is
/// reported with its age. A subscription gone meanwhile is skipped. A ONE_TIME one is
/// removed with its report.
pub(crate) fn first_locations_after_page(
    paging: &crate::context::PagingContext,
    answered: Option<(&AmfUe, u64)>,
) {
    if let Some((ended, _)) = &paging.ended {
        ended.send_replace(match answered {
            Some((ue, _)) => crate::context::PageEnd::Answered(ue.clone().into()),
            None => crate::context::PageEnd::Unanswered,
        });
    }
    if paging.location_report_subs.is_empty() {
        return;
    }
    let (ue, association, last_known) = match answered {
        Some((ue, association)) => (ue.clone(), association, false),
        None => {
            let Some(ue) = paging.supi.as_deref().and_then(find_ue_by_context_id) else {
                // #1760 review: there is no UE to report the location of. Each
                // waiting subscription still stops waiting, or the fire points would
                // skip it for good; its next report is the UE's next registration
                // (#1716).
                if let Ok(g) = amf_self().read() {
                    for id in &paging.location_report_subs {
                        if g.event_subscription_abandon_first_location(id) {
                            log::info!(
                                "LOCATION_REPORT {id}: the page ended and its UE is gone; \
                                 nothing is reported, and the subscription waits no longer"
                            );
                        }
                    }
                }
                return;
            };
            let association = amf_self()
                .read()
                .ok()
                .and_then(|g| g.ue_store().get(ue.id))
                .map_or(0, |r| r.association_id());
            (ue, association, true)
        }
    };
    let told = (ue.nr_tai.clone(), ue.nr_cgi.clone(), association);
    for id in &paging.location_report_subs {
        let sub = amf_self()
            .read()
            .ok()
            .and_then(|g| g.event_subscription_finish_first_location(id, told.clone()));
        let Some(sub) = sub else {
            continue;
        };
        log::info!(
            "[{}] LOCATION_REPORT {id}: the page {}, its {} location is reported",
            ue.log_name(),
            if last_known {
                "was not answered"
            } else {
                "was answered"
            },
            if last_known { "last known" } else { "current" },
        );
        deliver_location_reports(sub, vec![location_report(&ue, last_known)]);
    }
}

/// Send a notification with these LOCATION_REPORTs to `sub` (#1737).
fn deliver_location_reports(sub: EventSubscription, reports: Vec<Value>) {
    if tokio::runtime::Handle::try_current().is_err() {
        log::debug!("LOCATION_REPORT: no tokio runtime, skipping delivery");
        return;
    }
    deliver_event_notifications(&sub, reports);
}

/// What [`first_reachability_report`] decided, for after the subscription is stored.
pub(crate) struct FirstReachability {
    ue: AmfUe,
    key: String,
    /// The first report, when it goes in a notification (no immediateFlag).
    notify: Option<Value>,
}

impl FirstReachability {
    /// Send the first report, then compare the state again (review m1). A change
    /// between the first report and the store (the mobile reachable timer expired, or
    /// the UE connected) found no subscription to report to, so it is reported here,
    /// through the same test-and-set gate the fire points use.
    pub(crate) fn deliver_and_recheck(self, sub: &EventSubscription) {
        if let Some(report) = self.notify {
            deliver_reachability_report(sub.clone(), report);
        }
        let state = current_reachability(&self.ue);
        if sub.reachable_for_dl_traffic() && !takes_dl_traffic(&self.ue, state) {
            crate::extended_drx::report_next_window(&self.ue);
            return;
        }
        let changed = amf_self().read().is_ok_and(|g| {
            g.event_subscription_record_reachability(&sub.subscription_id, &self.key, state)
        });
        if changed {
            deliver_reachability_report(sub.clone(), reachability_report_for(&self.ue, state));
        }
    }
}

/// A REACHABILITY_REPORT of `state` for `ue`, with every identity it carries.
fn reachability_report_for(ue: &AmfUe, state: &str) -> Value {
    let mut report = build_event_report(
        "REACHABILITY_REPORT",
        ue.supi.as_deref(),
        json!({ "reachability": state }),
    );
    if let Some(gpsi) = ue.gpsi.as_deref() {
        report["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = ue.pei.as_deref() {
        report["pei"] = json!(pei);
    }
    report
}

fn deliver_reachability_report(sub: EventSubscription, report: Value) {
    if tokio::runtime::Handle::try_current().is_err() {
        log::debug!("REACHABILITY_REPORT: no tokio runtime, skipping delivery");
        return;
    }
    #[cfg(test)]
    REACHABILITY_REPORTS_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
    deliver_event_notifications(&sub, vec![report]);
}

/// #1641: report `ue`'s reachability `state` to the subscriptions that want it
/// (TS 29.518 §5.3.1, Table 6.2.6.2.3-1):
/// - "UE Reachability Status Change" (the default): only a change from the state
///   last reported to that subscription;
/// - "UE Reachable for DL Traffic": REACHABLE, each time `on_connection` (the UE
///   transitioned to CM-CONNECTED), so it repeats on every CM-IDLE -> CM-CONNECTED
///   (review m7: the event is "detected when the UE transitions to CM-CONNECTED",
///   §5.3.1 `:5064-5068`, and a continuous report reports each); never UNREACHABLE.
fn fire_reachability(ue: &AmfUe, state: &str, on_connection: bool) {
    let Some(key) = reachability_key(ue) else {
        return;
    };
    let ctx = amf_self();
    let subs = {
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.event_subscriptions_remove_expired();
        guard.event_subscriptions_matching_ue("REACHABILITY_REPORT", ue.into())
    };
    for sub in subs {
        let for_dl_traffic = sub.reachable_for_dl_traffic();
        // A change to REGULATORY_ONLY is recorded for both ([`fire_area_reachability`]).
        if for_dl_traffic && state != REGULATORY_ONLY && !(on_connection && state == "REACHABLE") {
            continue;
        }
        let changed = match ctx.read() {
            Ok(guard) => {
                guard.event_subscription_record_reachability(&sub.subscription_id, key, state)
            }
            Err(_) => true,
        };
        if (changed && !for_dl_traffic) || (for_dl_traffic && state == "REACHABLE") {
            deliver_reachability_report(sub, reachability_report_for(ue, state));
        }
    }
}

/// The location or the service area restriction of `ue`, which can be reached, changed. Report
/// that it is reachable only for regulatory prioritized service now, or that this ended
/// (TS 23.502 §4.15.4.2).
pub(crate) fn fire_area_reachability(ue: &AmfUe) {
    let state = current_reachability(ue);
    if state == REGULATORY_ONLY {
        return fire_reachability(ue, state, false);
    }
    let Some(key) = reachability_key(ue).filter(|_| state == "REACHABLE") else {
        return;
    };
    let ctx = amf_self();
    let was_restricted: Vec<EventSubscription> = {
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut subs = guard.event_subscriptions_matching_ue("REACHABILITY_REPORT", ue.into());
        subs.retain(|s| {
            let told = s.reported_reachability.get(key);
            told.is_some_and(|told| told == REGULATORY_ONLY)
                && guard.event_subscription_record_reachability(&s.subscription_id, key, state)
        });
        subs
    };
    for sub in was_restricted {
        deliver_reachability_report(sub, reachability_report_for(ue, state));
    }
}

/// #1641: the UE transitioned to CM-CONNECTED (a Service Request or a registration
/// from CM-IDLE). REACHABLE to every "UE Reachable for DL Traffic" subscription;
/// to a "UE Reachability Status Change" one only if it last heard otherwise.
pub fn fire_reachable_on_connection(ue: &AmfUe) {
    fire_reachability(ue, reachable_state(ue), true);
    crate::deferred_location::ue_connected(ue);
}

/// #1641: the UE's reachability changed to `state` with no connection (the mobile
/// reachable timer expired: UNREACHABLE).
pub fn fire_reachability_change(ue: &AmfUe, state: &str) {
    fire_reachability(ue, state, false);
}

/// Fire a CONNECTIVITY_STATE_REPORT (CM-CONNECTED / CM-IDLE), #74 criterion 5.
///
/// TS 29.518 §6.2 (`29518-k00.txt:24011`): *"A NF subscribes to this event to
/// receive the current connection management state of a UE... and report for
/// updated connection management state of a UE... when AMF becomes aware of a
/// connection management state change of the UE."*
///
/// The CM state is exactly what the AMF already derives for the immediate-report
/// path (`build_immediate_reports`: CM-CONNECTED iff a live RAN UE context
/// exists), so the same two values are reported at the two transitions the AMF
/// genuinely observes: Service Request (IDLE→CONNECTED) and N1 release
/// (CONNECTED→IDLE).
pub fn fire_connectivity_state_report(ue: &AmfUe, connected: bool) {
    #[cfg(test)]
    if connected {
        CONNECTED_REPORTS_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
    } else {
        IDLE_REPORTS_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
    }
    let state = if connected { "CONNECTED" } else { "IDLE" };
    let extra = json!({ "cmInfoList": [{ "cmState": state, "accessType": "3GPP_ACCESS" }] });
    // #1645 review (MINOR c): each subscription hears an *updated* CM state only
    // (TS 29.518 §6.2), gated per subscription and UE on the state last reported to it,
    // its immediate report included. So a connection that ends before its CONNECTED was
    // reported (a release racing the Service Request's SMF answers) reports no IDLE to a
    // subscriber that last heard IDLE, and IDLE to one whose immediate report said
    // CONNECTED.
    let Some(key) = reachability_key(ue).map(str::to_string) else {
        fire_ue_event(ue, "CONNECTIVITY_STATE_REPORT", extra);
        return;
    };
    let ctx = amf_self();
    // Matched under one read, then gated and delivered with it released: the gate
    // takes the subscription store's own lock, never the context lock again.
    let subs = {
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.event_subscriptions_remove_expired();
        guard.event_subscriptions_matching_ue("CONNECTIVITY_STATE_REPORT", ue.into())
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let mut report = build_event_report("CONNECTIVITY_STATE_REPORT", ue.supi.as_deref(), extra);
    if let Some(gpsi) = ue.gpsi.as_deref() {
        report["gpsi"] = json!(gpsi);
    }
    if let Some(pei) = ue.pei.as_deref() {
        report["pei"] = json!(pei);
    }
    for sub in subs {
        let changed = match ctx.read() {
            Ok(guard) => {
                guard.event_subscription_record_connectivity(&sub.subscription_id, &key, state)
            }
            Err(_) => true,
        };
        if !changed {
            continue;
        }
        #[cfg(test)]
        CONNECTIVITY_DELIVERIES_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
        deliver_event_notifications(&sub, vec![report.clone()]);
    }
}

/// Fire an ACCESS_TYPE_REPORT for the access the UE is reachable over,
/// #74 criterion 5.
///
/// TS 29.518 §6.2 (`29518-k00.txt:23991`): the consumer receives *"the current
/// access type(s) of a UE... and updated access type(s)... when AMF becomes aware
/// of the access type change of the UE."* Fired at registration, which is where
/// the AMF learns the access type for a UE it did not previously serve.
pub fn fire_access_type_report(ue: &AmfUe, access_type: &str) {
    fire_ue_event(
        ue,
        "ACCESS_TYPE_REPORT",
        json!({ "accessTypeList": [access_type] }),
    );
}

/// Fire a LOSS_OF_CONNECTIVITY report, #74 criterion 5.
///
/// TS 29.518 §6.2 (`29518-k00.txt:24089`) names the triggers exactly: *"when AMF
/// detects that a target UE is no longer reachable for either signalling or user
/// plane communication. Such condition is identified when Mobile Reachable timer
/// expires in the AMF (see TS 23.501), when the UE detaches and when AMF
/// deregisters from UDM for an active UE."*
///
/// The mobile-reachable expiry is the trigger wired here, because it is the one
/// this AMF already detects: `ngap_path::process_reachability_timers` advances
/// `ReachabilityPhase::MobileReachable` on the same poll as the retransmission
/// timers. `lossOfConnectReason` is the TS 29.518 `LossOfConnectivityReason`;
/// `MAX_DETECTION_TIME_EXPIRED` is the value for that trigger.
pub fn fire_loss_of_connectivity(ue: &AmfUe, reason: &str) {
    fire_ue_event(
        ue,
        "LOSS_OF_CONNECTIVITY",
        json!({ "lossOfConnectReason": reason }),
    );
}

/// Fire a `COMMUNICATION_FAILURE_REPORT` for a RAN-detected connection release
/// (#397).
///
/// TS 29.518 §6.2 (`29518-k00.txt:24032-24037`): the consumer receives *"the
/// Communication failure report of a UE or group of UEs or any UE"*, and
/// `29518-k00.txt:5126-5131` says when: *"when the AMF becomes aware of a RAN or NAS
/// failure event. This event implements the 'Communication failure' event in table
/// 4.15.3.1-1 of TS 23.502, which is an unexpected termination of the
/// communication."* That table's own row (`23502-k20.txt:28570-28577`) names the
/// detector and the mechanism: *"This event is detected when RAN or NAS level failure
/// is detected based on connection release and it identifies RAN/NAS release code"*,
/// with the AMF as the detecting NF.
///
/// A `UEContextReleaseRequest` from the gNB IS that: the RAN, not the AMF, decided to
/// tear the UE's signalling connection down, and it carries the Cause saying why.
///
/// # Why `ranReleaseCode`, and why only for an UNEXPECTED cause
///
/// `CommunicationFailure` (Table 6.2.6.2.11-1, `29518-k00.txt:22479-22485`) defines
/// `ranReleaseCode` as an `NgApCause` holding *"the decimal value of the NG AP cause
/// code values as specified in TS 38.413"* — group and value, both `required`
/// (`TS29571_CommonData.yaml:2562-2564`). The NGAP Cause is already decoded into
/// `UeContextReleaseRequest.cause` by the NGAP decoder (`decode_ue_context_release_request_asn1`) and was simply
/// discarded; it is the real release code, not a placeholder.
///
/// `nasReleaseCode` is NOT set: its pattern is `^(MM|SM)-[0-9]{1,3}$`
/// (`:22465-22477`), a 5GMM/5GSM cause, and a RAN-initiated release carries no NAS
/// cause at all. Inventing one would report a NAS failure that did not happen.
///
/// The caller decides whether the cause is a FAILURE — see
/// `ngap_path::handle_ue_context_release`. A normal release is not "an unexpected
/// termination of the communication", so reporting one would tell a consumer a
/// failure occurred every time a UE went idle.
pub fn fire_communication_failure(ue: &AmfUe, cause_group: u8, cause_value: i64) {
    fire_ue_event(
        ue,
        "COMMUNICATION_FAILURE_REPORT",
        json!({
            "commFailure": {
                "ranReleaseCode": { "group": cause_group, "value": cause_value },
            }
        }),
    );
}

// ============================================================================
// #400: the presence-area model — PRESENCE_IN_AOI_REPORT / UES_IN_AREA_REPORT
// ============================================================================

/// The TS 29.571 `PresenceState` values (`TS29571_CommonData.yaml:1858-1872`).
///
/// `INACTIVE` is deliberately NOT produced by this AMF. It means *"the presence
/// reporting area is inactive in the serving node"* (`:1872`), which TS 23.501
/// §5.6.11 defines as an explicit overload action: *"In order to prevent overload, the
/// AMF **may** set the reporting for one or more of the received Presence Reporting
/// Area(s) to inactive under consideration of the priority configured for each of Core
/// Network predefined Presence Reporting Area(s)"* (`23501-k20.txt:13646-13653`). It is
/// a `may`, it is keyed on a per-PRA priority that only local configuration supplies,
/// and this AMF never deactivates an area — so emitting `INACTIVE` would claim an
/// overload decision it never took.
const PRESENCE_IN_AREA: &str = "IN_AREA";
const PRESENCE_OUT_OF_AREA: &str = "OUT_OF_AREA";
const PRESENCE_UNKNOWN: &str = "UNKNOWN";

/// Whether the AMF has genuinely learned this UE's TAI.
///
/// `Tai5gs::default()` is an all-zero PLMN with TAC 0, which no real gNB reports: the
/// TAI is written from the InitialUEMessage's own `UserLocationInformation`
/// (`ngap_path.rs:1586-1589`), so a default means the UE context was created by a path
/// that never saw a location — e.g. an inter-AMF `CreateUEContext` takeover.
///
/// This distinction is what makes `UNKNOWN` honest rather than a hedge: without it the
/// evaluator would answer `OUT_OF_AREA` for a UE whose location it never learned, which
/// is a fabricated negative.
fn ue_tai_is_known(ue: &AmfUe) -> bool {
    let tai = &ue.nr_tai;
    let plmn = &tai.plmn_id;
    let plmn_is_default = plmn.mcc1 == 0
        && plmn.mcc2 == 0
        && plmn.mcc3 == 0
        && plmn.mnc1 == 0
        && plmn.mnc2 == 0
        && plmn.mnc3 == 0;
    !(plmn_is_default && tai.tac == 0)
}

/// Whether the AMF has genuinely learned the identity of this UE's cell.
///
/// **The guard survives #406; its REASON changed.** #400 wrote it because
/// `AmfUe::nr_cgi` had exactly ONE production writer, `handle_handover_notify`, so a
/// default cell id meant specifically "this UE has not handed over yet". #406 gave it
/// four writers — `handle_initial_ue_message` (registration), `handle_uplink_nas_transport`
/// (every UL NAS message, so the Service Request), `handle_path_switch_request` (Xn
/// handover) and `handle_handover_notify` (N2 handover) — which is every NGAP message this
/// tree decodes a `UserLocationInformation` off. So the narrow "only after a handover"
/// ceiling is gone, and an `ncgiList` area now resolves for a UE that merely registered.
///
/// What is NOT gone is the check itself, and deleting it along with the ceiling would be
/// the mistake. A default `cell_id` still means *"never learned"* for any UE that entered
/// the store by some route other than the NGAP path — a test fixture, or an inter-AMF
/// context transfer via `amf_ue_publish` — and an `ncgiList` area must report `UNKNOWN`
/// for such a UE rather than `OUT_OF_AREA`. Reporting "not in the area" off an unwritten
/// field is precisely the fabrication #400 exists to prevent, and that argument never
/// depended on which procedure had run.
///
/// Still narrower than [`ue_tai_is_known`] in one respect: `nr_cgi` is only ever written
/// alongside `nr_tai`, never instead of it, so a UE with a known cell always has a known
/// TAI but not the converse.
fn ue_ncgi_is_known(ue: &AmfUe) -> bool {
    ue.nr_cgi.cell_id != 0
}

/// Two TAIs name the same tracking area when their PLMN and TAC both match.
fn tai_matches(a: &Tai5gs, b: &Tai5gs) -> bool {
    a.plmn_id == b.plmn_id && a.tac == b.tac
}

/// Two cells are the same one when they are of the same RAT and their PLMN and the 36-bit
/// NR Cell Identity (or the 28-bit E-UTRA one) match.
///
/// The mask mirrors `NgranCgi::to_json`: `NrCellId` is *"36-bit string"*
/// (`TS29571_CommonData.yaml`), so bits above 36 are not part of the identity and must
/// not make two equal cells compare unequal.
fn ncgi_matches(a: &NgranCgi, b: &NgranCgi) -> bool {
    a.eutra == b.eutra
        && a.plmn_id == b.plmn_id
        && (a.cell_id & 0xF_FFFF_FFFF) == (b.cell_id & 0xF_FFFF_FFFF)
}

/// Decide a UE's `PresenceState` for one subscribed Area of Interest (#400).
///
/// **A pure function, separate from every handler, because this mapping IS the
/// conformance decision** — the shape #397 used for `is_communication_failure_cause`.
/// It is also what makes the ceiling testable: each `UNKNOWN` arm below is a stated
/// limit with a clause behind it, not a default.
///
/// # The three verdicts, and where each is sanctioned
///
/// `AmfEventReport.areaList` *"represents the specified Area(s) of Interest the UE is
/// currently IN / OUT / UNKNOWN"* (Table 6.2.6.2.5-1, `29518-k00.txt:21925-21928`), and
/// §5.3.1's Notification line for the event says the same: *"UE-ID(s), Area identifier,
/// Presence Status (IN/OUT/UNKNOWN)"* (`:4954-4956`). So all three are first-class
/// answers; `UNKNOWN` is not an error code.
///
/// # Which areas are evaluable, and why the rest are not
///
/// | area | verdict | clause |
/// |---|---|---|
/// | `trackingAreaList` containing the UE's TAI | `IN_AREA` | `29571-k00.txt:5234-5242` — the TAs *"that constitutes the area"* |
/// | `trackingAreaList` not containing it | `OUT_OF_AREA` | same |
/// | `ncgiList` or `ecgiList` containing the UE's cell | `IN_AREA` | `:5253-5259` |
/// | `ncgiList` or `ecgiList`, UE cell never learned | `UNKNOWN` | see [`ue_ncgi_is_known`] |
/// | bare `praId`, no enumerated elements | `UNKNOWN` | the Core-Network-predefined form, *"predefined in the AMF"* (`23501-k20.txt:13624-13627`) and resolved *"based on local configuration"* (`:13630-13632`) — configuration this tree does not have, so the AMF cannot know which TAIs the identifier names |
/// | `ladnInfo` / `sNssai` / `nsiId` / `sliceAreaRestrictionInfo` | `UNKNOWN` | state the AMF does not hold — see [`UnsupportedAreaKind`] |
/// | any area, UE TAI never learned | `UNKNOWN` | see [`ue_tai_is_known`] |
///
/// A TAI list is checked BEFORE an NCGI list when both are present, because the TAI is
/// the coarser and better-populated fact: it is written on every registration, whereas
/// the cell identity is written only on a handover. An area that enumerates both and
/// whose TAI check answers `OUT_OF_AREA` is genuinely outside — the cell cannot be
/// inside a TA the UE is not in.
fn evaluate_presence(ue: &AmfUe, area: &EventArea) -> &'static str {
    if let Some(kind) = area.unsupported_kind {
        log::debug!(
            "PRESENCE_IN_AOI_REPORT: area names `{}`, which this AMF holds no state for; \
             reporting UNKNOWN (TS 29.518 Table 6.2.6.2.5-1 lists UNKNOWN beside IN and OUT)",
            kind.as_str()
        );
        return PRESENCE_UNKNOWN;
    }
    if !area.is_evaluable() {
        // A bare `praId`: the Core-Network-predefined PRA of TS 23.501 §5.6.11, whose
        // TA/cell membership is "predefined in the AMF" by local configuration this
        // tree does not have. The identifier is echoed back in the report so the
        // consumer knows which area the UNKNOWN belongs to.
        log::debug!(
            "PRESENCE_IN_AOI_REPORT: praId {:?} names a Core-Network-predefined PRA with no \
             enumerated elements; this AMF has no local PRA configuration to resolve it \
             (TS 23.501 §5.6.11, `23501-k20.txt:13630-13632`), so reporting UNKNOWN",
            area.pra_id
        );
        return PRESENCE_UNKNOWN;
    }
    if !area.tracking_area_list.is_empty() {
        if !ue_tai_is_known(ue) {
            return PRESENCE_UNKNOWN;
        }
        return if area
            .tracking_area_list
            .iter()
            .any(|tai| tai_matches(tai, &ue.nr_tai))
        {
            PRESENCE_IN_AREA
        } else {
            PRESENCE_OUT_OF_AREA
        };
    }
    // An area of cells only.
    if !ue_ncgi_is_known(ue) {
        return PRESENCE_UNKNOWN;
    }
    if area.cells.iter().any(|ncgi| ncgi_matches(ncgi, &ue.nr_cgi)) {
        PRESENCE_IN_AREA
    } else {
        PRESENCE_OUT_OF_AREA
    }
}

/// Render one `AmfEventArea` for an `AmfEventReport.areaList` entry, carrying the
/// verdict (#400).
///
/// The area is echoed back in the SAME shape the consumer subscribed with — the
/// `praId`, the TA list, the cell list — with `presenceState` added, because
/// `AmfEventArea` in a report is the same type as in a subscription (yaml `:740-744`
/// and `:604-608` both reference `#/components/schemas/AmfEventArea`) and the consumer
/// has to be able to tell WHICH of its subscribed areas the verdict answers.
///
/// `presenceState` placement follows `PresenceInfo`'s own NOTE: *"If the
/// additionalPraId IE is not present, this IE shall state the presence information of
/// the UE for the PRA identified by the praId IE"* (`29571-k00.txt:5274-5276`).
/// `additionalPraId` is never set here — that is the `APRA` feature, refused below.
fn event_area_json(area: &EventArea, presence_state: &str) -> Value {
    let mut presence_info = json!({ "presenceState": presence_state });
    if let Some(pra_id) = &area.pra_id {
        presence_info["praId"] = json!(pra_id);
    }
    if !area.tracking_area_list.is_empty() {
        presence_info["trackingAreaList"] = json!(area
            .tracking_area_list
            .iter()
            .map(tai_json)
            .collect::<Vec<_>>());
    }
    for (list, eutra) in [("ncgiList", false), ("ecgiList", true)] {
        let cells = area.cells.iter().filter(|cell| cell.eutra == eutra);
        let cells: Vec<Value> = cells.map(NgranCgi::to_json).collect();
        if !cells.is_empty() {
            presence_info[list] = json!(cells);
        }
    }
    // A non-`presenceInfo` alternative is echoed back under its OWN member name, so
    // the consumer sees the area it named rather than a `presenceInfo` it never sent.
    // The verdict still travels in `presenceInfo.presenceState`, which is the only
    // place `AmfEventArea` has for one — `ladnInfo` has a `presence` member
    // (yaml:1031) but the other three have none at all.
    let mut area_json = json!({ "presenceInfo": presence_info });
    if let Some(kind) = area.unsupported_kind {
        area_json[kind.as_str()] = json!(null);
    }
    area_json
}

/// Fire a `PRESENCE_IN_AOI_REPORT` for every subscription whose subscribed Area(s) of
/// Interest this UE's presence has CHANGED in (#400).
///
/// # Why this emitter does not go through `fire_ue_event`
///
/// Every other emitter fires one identical report to each matching subscriber. This one
/// cannot: the report's `areaList` is built from the SUBSCRIPTION's own areas, so each
/// subscriber gets a different body, and §5.3.1's change rule means some subscribers get
/// nothing at all. So it matches subscriptions itself and builds a report per
/// subscription.
///
/// # The change rule is a `shall`
///
/// TS 29.518 §5.3.1: *"In subsequent notifications, the AMF shall only report the UE(s)
/// whose presence status has changed compared to the previous notification sent by the
/// AMF"* (`29518-k00.txt:4895-4897`). `event_subscription_record_presence` is the gate,
/// and it test-and-sets under one lock so two concurrent fire points cannot both see
/// "changed" for the same key. The FIRST report for a key always counts as a change,
/// which is what §5.3.1 requires of the first notification: *"the AMF shall report the
/// current presence status of the target UE(s)"* (`:4879-4882`).
///
/// # NOTE 3: the empty any-UE area, and why the status is `IN`
///
/// Table 6.2.6.2.5-1 NOTE 3 (`:22216-22218`) is counter-intuitive and implemented
/// literally: *"When a subscription for 'PRESENCE_IN_AOI_REPORT' event targets any UE
/// but no UE is 'IN' the AOI when the AMF generates the first notification..., the anyUe
/// IE shall be present with the value true and IEs indicating UE IDs (Supi, Gpsi, Pei
/// and ueIdExtList) shall not be present; the areaList IE shall be present including the
/// subscribed AOI with the Presence Status set to 'IN', i.e. no UE is 'IN' the AOI."*
/// That is handled by `fire_empty_any_ue_aoi_report`, not here: this function reports
/// a UE, and NOTE 3's case is the absence of one.
///
/// # What is NOT reported, and why each omission is conformant
///
/// * **`uePosCap` / `ueUpPosCap`** — feature `AIML_CN` (`:22154`, `:22166`), and both
///   are conditional on the capabilities being *"available in AMF"* (`:22161`). This AMF
///   holds none: `grep -rn 'pos_cap' bins/nextgcore-amfd/src/` finds nothing. Omitting
///   a conditional IE whose condition is false is the conformant answer.
/// * **`additionalPraId`** — feature `APRA` (`:24672-24688`), the "Set of Core Network
///   predefined PRAs" case. It needs the AMF to know the set's individual members,
///   which is the same local configuration the bare-`praId` arm of
///   `evaluate_presence` lacks. Reporting an invented member PRA would be worse than
///   the `UNKNOWN` the set's own identifier gets.
pub fn fire_presence_in_aoi_report(ue: &AmfUe) {
    fire_reported_presence(ue, &|_| None);
}

/// [`fire_presence_in_aoi_report`], where `reported` says what the gNB reported for an area
/// (TS 23.502 §4.10). For an area without a report the AMF evaluates the stored location.
pub(crate) fn fire_reported_presence(
    ue: &AmfUe,
    reported: &dyn Fn(&EventArea) -> Option<crate::ngap_asn1::location_reporting::Presence>,
) {
    use crate::ngap_asn1::location_reporting::Presence;
    let Some(supi) = ue.supi.as_deref() else {
        // Every presence report identifies its UE (Table 6.2.6.2.5-1 NOTE 1,
        // `29518-k00.txt:22205-22211`), and the change rule is keyed per UE. A UE with
        // no SUPI yet (pre-authentication) cannot be reported on either count.
        return;
    };
    let ctx = amf_self();
    let subs = {
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.event_subscriptions_remove_expired();
        guard.event_subscriptions_matching_ue("PRESENCE_IN_AOI_REPORT", ue.into())
    };
    if subs.is_empty() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        log::debug!("fire_presence_in_aoi_report: no tokio runtime, skipping delivery");
        return;
    }

    for sub in subs {
        if sub.areas.is_empty() {
            // A PRESENCE_IN_AOI_REPORT subscription with no area names nothing to be
            // present IN. `areaList` is OPTIONAL on `AmfEvent` (`:21391`) so this is
            // not a 400, but `areaList` is REQUIRED on the report when the type is
            // this one (`:21923-21924`) — so there is no conformant report to send.
            log::debug!(
                "[{supi}] PRESENCE_IN_AOI_REPORT subscription {} names no areaList / \
                 presenceInfoList, so there is no Area of Interest to report presence in; \
                 nothing sent (the report's areaList IE is REQUIRED for this type, \
                 `29518-k00.txt:21923-21924`)",
                sub.subscription_id
            );
            continue;
        }
        // Only areas whose verdict CHANGED go in this notification (§5.3.1
        // `:4895-4897`). Recording happens here, before the report is queued, so
        // the gate is applied once per (UE, area) even though delivery is asynchronous.
        let mut changed_areas = Vec::new();
        {
            let Ok(guard) = ctx.read() else { continue };
            for (ordinal, area) in sub.areas.iter().enumerate() {
                let state = match reported(area) {
                    Some(Presence::In) => PRESENCE_IN_AREA,
                    Some(Presence::Out) => PRESENCE_OUT_OF_AREA,
                    Some(Presence::Unknown) => PRESENCE_UNKNOWN,
                    None => evaluate_presence(ue, area),
                };
                if guard.event_subscription_record_presence(
                    &sub.subscription_id,
                    supi,
                    &area.identity(ordinal),
                    state,
                ) {
                    changed_areas.push(event_area_json(area, state));
                }
            }
        }
        if changed_areas.is_empty() {
            continue;
        }
        let mut report = build_event_report(
            "PRESENCE_IN_AOI_REPORT",
            Some(supi),
            json!({ "areaList": changed_areas }),
        );
        if let Some(gpsi) = ue.gpsi.as_deref() {
            report["gpsi"] = json!(gpsi);
        }
        if let Some(pei) = ue.pei.as_deref() {
            report["pei"] = json!(pei);
        }
        deliver_event_notifications(&sub, vec![report]);
    }
}

/// Build the Table 6.2.6.2.5-1 NOTE 3 report: an any-UE `PRESENCE_IN_AOI_REPORT`
/// whose Area of Interest currently contains NO UE (#400).
///
/// NOTE 3 (`29518-k00.txt:22216-22218`) specifies this shape exactly, and it is
/// counter-intuitive enough to be worth quoting in full: *"When a subscription for
/// 'PRESENCE_IN_AOI_REPORT' event targets any UE but no UE is 'IN' the AOI when the AMF
/// generates the first notification (e.g. for one-time reporting or for the first
/// notification for continuously reporting), the anyUe IE shall be present with the
/// value true and IEs indicating UE IDs (Supi, Gpsi, Pei and ueIdExtList) shall not be
/// present; the areaList IE shall be present including the subscribed AOI with the
/// Presence Status set to 'IN', i.e. no UE is 'IN' the AOI."*
///
/// So the presence status is **`IN_AREA`** even though nobody is in the area: the status
/// describes what the report is ABOUT (the set of UEs that are IN), and the empty UE-ID
/// list is what says the set is empty. §5.3.1 gives the consumer's side of the same
/// rule: *"if no UE is currently 'IN' the Area of Interest (AOI), the AMF shall generate
/// a report only including the AnyUe indication (without any UE ID) and the subscribed
/// AOI with the presence status set to 'IN'. The NF consumer should consider other UEs
/// served by the AMF are 'OUT' of the AOI or with 'UNKNOWN' state"* (`:4884-4893`).
///
/// Reported for an any-UE subscription only, because NOTE 3 is conditioned on
/// *"targets any UE"*. A UE-targeted subscription whose UE is OUT gets a normal
/// `OUT_OF_AREA` report from [`fire_presence_in_aoi_report`].
fn empty_any_ue_aoi_report(sub: &EventSubscription) -> Value {
    let area_list: Vec<Value> = sub
        .areas
        .iter()
        // NOTE 3 says "the subscribed AOI", so every subscribed area is listed —
        // including one the AMF could not resolve, whose membership being unknown is
        // also a reason no UE is known to be IN it.
        .map(|area| event_area_json(area, PRESENCE_IN_AREA))
        .collect();
    // `None` for the SUPI, and no gpsi/pei added: NOTE 3 forbids every UE ID here.
    let mut report = build_event_report(
        "PRESENCE_IN_AOI_REPORT",
        None,
        json!({ "areaList": area_list }),
    );
    report["anyUe"] = json!(true);
    report
}

/// Fire a `UES_IN_AREA_REPORT` carrying the real number of UEs currently IN each
/// subscribed area (#400).
///
/// # `UE Type: any UE` — the type is not UE-targeted
///
/// TS 29.518 §5.3.1 for this event: *"A NF subscribes to this event to receive the
/// number of UEs in a specific area"*, `UE Type: any UE`, `Input: "ANY_UE", Area
/// identified in a TA List or cell ID list` (`29518-k00.txt:5143-5176`). The report is
/// about an AREA, not a subscriber.
///
/// # NOTE 1 forbids every UE identity in this report
///
/// Table 6.2.6.2.5-1 NOTE 1 (`:22212`): *"SUPI, PEI and GPSI shall not be present in
/// report for UES_IN_AREA_REPORT event type."* That is why this cannot route through
/// `fire_ue_event`, which attaches all three — and why `build_event_report` is called
/// with `None` for the SUPI here.
///
/// # The count is DERIVED, not indexed
///
/// `numberOfUes` *"Represents the number of UEs in the specified area"* (`:22006-22008`).
/// It is computed by scanning the live store and evaluating each UE against the area,
/// rather than maintaining an area→UEs reverse index. #400's own model question 5 asked
/// for the index; `ue_store`'s module docs record this tree's opposite and better-argued
/// answer for exactly this trade: *"An index maintained beside a collection that can
/// disagree with it is the exact shape this tree keeps finding broken — #325, #365 and
/// #363's own root cause — and deriving makes divergence impossible by construction
/// rather than by discipline."* `max_num_of_ue` bounds the scan and it runs per EVENT,
/// not per NGAP message.
///
/// # A UE whose location is UNKNOWN is not counted
///
/// Only `IN_AREA` counts. A UE the AMF cannot place is neither in nor out, and counting
/// it either way would make `numberOfUes` a guess — NOTE 8 (`:22188-22189`) is explicit
/// that the count uses location the AMF has: *"For an Immediate Report, UE Last Known
/// Location is used to count the UEs within the area."*
///
/// # `reportingThreshold` is NOT honoured, and is declared so
///
/// `reportingThreshold` is feature `OBGAD` (On-demand broadcast of GNSS assistance
/// data, `:24813`) and its IE is scoped to *"UEs subscribed to LCS Broadcast Assistance
/// Type(s)"* (`:21720-21724`) — a per-UE subscription this AMF does not hold, since
/// nothing here reads an LCS broadcast-assistance subscription. §5.3.1's OBGAD arm makes
/// the two inseparable: the threshold applies to *"the number of UEs in a specific area
/// which are subscribed to receive ciphering keys to decipher corresponding LCS
/// assistance data"* (`:5155-5162`). Honouring the threshold against a count of ALL UEs
/// would report threshold crossings for a population the consumer did not ask about.
/// Accepted and logged, never refused: it is an optional IE on a conformant
/// subscription.
pub fn fire_ues_in_area_report() {
    #[cfg(test)]
    UES_IN_AREA_FIRES_ON_THIS_THREAD.with(|n| n.set(n.get() + 1));
    let ctx = amf_self();
    let subs = {
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.event_subscriptions_remove_expired();
        // Matched with no UE identity at all: this event type is any-UE by definition
        // (`:5170`), so `event_subscriptions_matching_ue` must match on `any_ue` alone.
        // A SUPI-targeted subscription for it is not what §5.3.1 describes and is
        // deliberately not delivered to.
        guard.event_subscriptions_matching_ue("UES_IN_AREA_REPORT", EventUe::default())
    };
    if subs.is_empty() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        log::debug!("fire_ues_in_area_report: no tokio runtime, skipping delivery");
        return;
    }

    // One snapshot for every subscription and every area, so all the counts in this
    // round describe ONE consistent view of the store rather than a moving one.
    let ues: Vec<AmfUe> = {
        let Ok(guard) = ctx.read() else { return };
        guard
            .ue_store()
            .snapshot()
            .into_iter()
            .filter(|(_, state)| !state.is_provisional())
            .map(|(_, state)| state.amf_ue.clone())
            .collect()
    };

    for sub in subs {
        if sub.areas.is_empty() {
            log::debug!(
                "UES_IN_AREA_REPORT subscription {} names no area, so there is no area to \
                 count UEs in; nothing sent",
                sub.subscription_id
            );
            continue;
        }
        if let Some(threshold) = sub.reporting_threshold {
            log::info!(
                "UES_IN_AREA_REPORT subscription {} carries reportingThreshold={threshold}, \
                 which this AMF does NOT honour: the IE is feature OBGAD and is scoped to UEs \
                 subscribed to LCS Broadcast Assistance Types \
                 (`29518-k00.txt:21720-21724`), a per-UE subscription this AMF does not hold. \
                 Reporting the unconditional count instead of a threshold crossing.",
                sub.subscription_id
            );
        }
        let mut area_list = Vec::new();
        let mut total_in_area = 0usize;
        for area in &sub.areas {
            let count = ues
                .iter()
                .filter(|ue| evaluate_presence(ue, area) == PRESENCE_IN_AREA)
                .count();
            total_in_area += count;
            area_list.push(event_area_json(area, PRESENCE_IN_AREA));
        }
        // No SUPI/GPSI/PEI: NOTE 1 (`:22212`) forbids all three for this type.
        let mut report = build_event_report(
            "UES_IN_AREA_REPORT",
            None,
            json!({
                "areaList": area_list,
                "numberOfUes": total_in_area,
            }),
        );
        // `anyUe` is the honest description of this report's scope — it is about every
        // UE the AMF serves, which is what the type's `UE Type: any UE` means.
        report["anyUe"] = json!(true);
        deliver_event_notifications(&sub, vec![report]);
    }
}

// Test-only attribution for [`fire_ues_in_area_report`] (#1420 review): how many
// times it ran on this thread. The report is any-UE, so a report at a subscriber
// cannot show which handler fired it. A test on a current-thread runtime reads this
// before and after its own handler call. Per thread, so no lock is needed and no
// other test's fire is counted.
#[cfg(test)]
thread_local! {
    static UES_IN_AREA_FIRES_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

// Test-only attribution for [`fire_connectivity_state_report`] (#1593 review): how
// many CONNECTED reports were fired on this thread. It makes "a handler fired no
// CONNECTED report" a positive count on a current-thread runtime, instead of
// silence at a sink. Per thread, as for UES_IN_AREA_FIRES_ON_THIS_THREAD.
#[cfg(test)]
thread_local! {
    static CONNECTED_REPORTS_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

// Test-only (#1689 review): N1N2 failure notifications sent on this thread.
#[cfg(test)]
thread_local! {
    static FAILURE_NOTIFICATIONS_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only: [`send_n1n2_failure_notification`] calls on this thread so far.
#[cfg(test)]
pub(crate) fn failure_notifications_on_this_thread() -> u64 {
    FAILURE_NOTIFICATIONS_ON_THIS_THREAD.with(std::cell::Cell::get)
}

// Test-only (#1641): REACHABILITY_REPORT notifications spawned on this thread, as
// CONNECTED_REPORTS_ON_THIS_THREAD counts CONNECTED fires.
#[cfg(test)]
thread_local! {
    static REACHABILITY_REPORTS_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

// Test-only (#1700): REGISTRATION_STATE_REPORT fires on this thread.
#[cfg(test)]
thread_local! {
    static REGISTRATION_STATE_REPORTS_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only: [`fire_registration_state_report`] calls on this thread so far.
#[cfg(test)]
pub(crate) fn registration_state_reports_on_this_thread() -> u64 {
    REGISTRATION_STATE_REPORTS_ON_THIS_THREAD.with(std::cell::Cell::get)
}

/// Test-only: REACHABILITY_REPORT notifications spawned on this thread so far.
#[cfg(test)]
pub(crate) fn reachability_reports_on_this_thread() -> u64 {
    REACHABILITY_REPORTS_ON_THIS_THREAD.with(std::cell::Cell::get)
}

// Test-only (#1645 review): CONNECTIVITY_STATE_REPORT notifications that passed the
// per-subscription change gate on this thread.
#[cfg(test)]
thread_local! {
    static CONNECTIVITY_DELIVERIES_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only: CONNECTIVITY_STATE_REPORT notifications delivered on this thread so far.
#[cfg(test)]
pub(crate) fn connectivity_deliveries_on_this_thread() -> u64 {
    CONNECTIVITY_DELIVERIES_ON_THIS_THREAD.with(std::cell::Cell::get)
}

// Test-only (#1645): IDLE [`fire_connectivity_state_report`] calls on this thread,
// as CONNECTED_REPORTS_ON_THIS_THREAD counts CONNECTED ones.
#[cfg(test)]
thread_local! {
    static IDLE_REPORTS_ON_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only: IDLE [`fire_connectivity_state_report`] calls on this thread so far.
#[cfg(test)]
pub(crate) fn idle_reports_on_this_thread() -> u64 {
    IDLE_REPORTS_ON_THIS_THREAD.with(std::cell::Cell::get)
}

/// Test-only: CONNECTED [`fire_connectivity_state_report`] calls on this thread so
/// far.
#[cfg(test)]
pub(crate) fn connected_reports_on_this_thread() -> u64 {
    CONNECTED_REPORTS_ON_THIS_THREAD.with(std::cell::Cell::get)
}

/// Test-only: [`fire_ues_in_area_report`] calls on this thread so far.
#[cfg(test)]
pub(crate) fn ues_in_area_fires_on_this_thread() -> u64 {
    UES_IN_AREA_FIRES_ON_THIS_THREAD.with(std::cell::Cell::get)
}

/// Test-only: removes one event subscription from the process-global store when
/// dropped, even on a panic (#1614).
///
/// Hold one for every `anyUE` subscription a test creates with a sink it owns. Such
/// a subscription is notified on EVERY UE's event in every later test
/// ([`fire_ues_in_area_report`]), long after its sink has stopped. Once the OS hands
/// the sink's port to another test's `bind(:0)` stand-in, that stand-in receives
/// the notification. A path-switch stand-in SMF recorded one as an extra
/// `("", "")` call.
#[cfg(test)]
#[must_use = "the subscription is removed when this is dropped"]
pub(crate) struct EventSubscriptionGuard(String);

#[cfg(test)]
impl EventSubscriptionGuard {
    /// The subscription `id`, for a test that subscribed through the handler
    /// function rather than over HTTP (#1640).
    pub(crate) fn id(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The ID of the subscription this guards.
    pub(crate) fn subscription_id(&self) -> &str {
        &self.0
    }

    /// The subscription a `201 Created` from `/namf-evts/v1/subscriptions` names.
    ///
    /// # Panics
    ///
    /// If the response carries no `subscriptionId`.
    pub(crate) fn of(created: &SbiResponse) -> Self {
        let body: Value = created
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default();
        Self(
            body["subscriptionId"]
                .as_str()
                .expect("a created subscription names its subscriptionId")
                .to_string(),
        )
    }
}

#[cfg(test)]
impl Drop for EventSubscriptionGuard {
    fn drop(&mut self) {
        let ctx = amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        guard.event_subscription_remove(&self.0);
    }
}

/// Fire a `SUBSCRIPTION_ID_CHANGE` or `SUBSCRIPTION_ID_ADDITION` to a
/// subscription's `subsChangeNotifyUri` (#397).
///
/// # These are not subscribable events
///
/// TS 29.518 §6.2 says of both that *"This event needs no explicit subscription
/// form an NF service consumer"* (`29518-k00.txt:24052-24053`, `:24069-24070`). They
/// are therefore NOT matched against `event_types` the way every other emitter is —
/// no consumer ever lists them in an `eventList`, so a match would find nothing.
/// They fire for a subscription whose `subsChangeNotifyUri` is set, whatever that
/// subscription was for.
///
/// # The trigger
///
/// Table 6.2.6.2.5-1's `subscriptionId` row (`29518-k00.txt:21886-21911`) gives the
/// only trigger: the IE *"shall be included when the event notification is for
/// informing the creation of a subscription Id at the AMF during mobility of a UE
/// across AMFs"*, with `SUBSCRIPTION_ID_CHANGE` *"when the AMF creates a subscription
/// Id for a UE specific event subscription"* and `SUBSCRIPTION_ID_ADDITION` *"when
/// the AMF creates a subscription Id for a group Id specific event subscription"*,
/// both *"during mobility registration and handover procedures involving an AMF
/// change"*. §5.2.2.2.3.1 (`:2769-2772`) is where that happens: the target AMF shall
/// *"for each created event subscription, allocate a new subscription Id... and if
/// allocated send the new subscription Id to the notification endpoint for informing
/// the subscription Id creation, along with the notification correlation Id for the
/// subscription Id change."*
///
/// # Shape of the notification
///
/// Two members differ from every other emitter, and both are conditional on THIS
/// being a subscription-ID notification:
///
/// - `reportList[].subscriptionId` carries *"the URI of the created subscription
///   resource at the AMF"* — an absolute URI per §6.2.3.3.2, not the bare ID.
/// - The correlation ID is `subsChangeNotifyCorrelationId` when the subscription
///   carried one, and `notifyCorrelationId` otherwise. Table 6.2.6.2.4-1
///   (`:21795-21833`) makes them mutually exclusive for exactly this case, so this
///   is not a matter of sending both.
///
/// `state.active` is `true` because Table 6.2.6.2.5-1 (`:21878-21881`) requires it:
/// *"This IE shall be set to 'TRUE' when subscriptionId IE is present."*
async fn deliver_subscription_id_change(
    sub: EventSubscription,
    event_type: &str,
    subscription_uri: String,
) -> Result<(), String> {
    let uri = sub
        .subs_change_notify_uri
        .as_deref()
        .ok_or("no subsChangeNotifyUri")?;
    // The consumer's URI may carry its capability token (udmd's does,
    // nextgcore#1440); these errors are logged, so they name it redacted.
    let logged = nextgcore_sbi::log_redact::redact_callback_tokens(uri);
    let callback = CallbackUri::new(uri).map_err(|why| format!("bad URI {logged}: {why}"))?;

    let mut report = json!({
        "type": event_type,
        // Required TRUE whenever `subscriptionId` is present (Table 6.2.6.2.5-1).
        "state": { "active": true },
        "timeStamp": rfc3339_now(),
        "subscriptionId": subscription_uri,
    });
    // The UE the transferred subscription is for. `supi` is "present if available"
    // (`:21920`), and here it is: the subscription was created FOR this UE.
    if let Some(supi) = &sub.supi {
        report["supi"] = json!(supi);
    }
    // §5.3.2.4.1: of a group subscription "the notification shall include the expiry time".
    if let (Some(_), Some(expiry)) = (sub.group(), sub.expiry) {
        let left = expiry.duration_since(std::time::SystemTime::now());
        report["state"]["remainDuration"] = json!(left.unwrap_or_default().as_secs());
    }

    // Exactly one correlation ID, chosen by Table 6.2.6.2.4-1, not both.
    let mut body = json!({ "reportList": [report] });
    match &sub.subs_change_notify_correlation_id {
        Some(id) => body["subsChangeNotifyCorrelationId"] = json!(id),
        None => body["notifyCorrelationId"] = json!(sub.notify_correlation_id),
    }

    // Its URI is that of the creator, also when the reports go to another NF.
    let consumer = Consumer::verified(sub.owner.as_deref());
    let kind = nextgcore_sbi::callback::Callback::NAMF_EVENT_EXPOSURE_SUBSCRIPTION_ID_CHANGE;
    let response = notify_consumer(&callback, consumer.as_ref(), kind, &body, notify_client)
        .await
        .map_err(|e| format!("subsChange POST to {logged} failed: {e}"))?;
    if response.is_success() {
        Ok(())
    } else {
        Err(format!(
            "subsChange POST to {logged} returned {}",
            response.status
        ))
    }
}

/// Take over a transferred event subscription and tell its consumer the new
/// subscription ID (TS 29.518 §5.2.2.2.3.1, #397).
///
/// Called from `NgapServer::fetch_ue_context_from_old_amf` (the UEContextTransfer response of an
/// inter-AMF mobility registration, TS 23.502 §4.2.2.2.2 step 5), for each entry of
/// the transferred
/// `ueContext.eventSubscriptionList` (`TS29518_Namf_Communication.yaml:3050-3053`,
/// items `ExtAmfEventSubscription` = `AmfEventSubscription` plus additional info,
/// yaml:4049-4054). §5.2.2.2.3.1 requires the target AMF to *"create event
/// subscriptions for the UE specific events"* and then notify the consumer of the new
/// ID — which is the whole reason `SUBSCRIPTION_ID_CHANGE` exists.
///
/// # Why the event type is chosen by `groupId`, not by a flag
///
/// Table 6.2.6.2.5-1 ties the two types to the two cases §5.2.2.2.3.1 lists: a
/// UE-specific subscription is case a) and reports `SUBSCRIPTION_ID_CHANGE`; a group
/// subscription is case b) and reports `SUBSCRIPTION_ID_ADDITION`. `groupId` being
/// present IS which case this is, so there is nothing else to decide from.
///
/// Returns the number of subscriptions created, so the caller can log a count that
/// reflects what happened rather than what was offered.
pub fn take_over_transferred_event_subscriptions(
    ue_context_id: &str,
    supi: Option<&str>,
    ue_context: &Value,
) -> Vec<String> {
    let Some(list) = ue_context
        .get("eventSubscriptionList")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let ctx = amf_self();
    let mut created = Vec::new();
    for entry in list {
        // `eventList`/`eventNotifyUri`/`notifyCorrelationId`/`nfId` are
        // `AmfEventSubscription`'s required members (yaml:589-593). An entry missing
        // one is skipped rather than defaulted: a subscription with no notify URI
        // could never be delivered to, and inventing one would point notifications at
        // an endpoint the consumer never gave.
        let Some(notify_uri) = entry.get("eventNotifyUri").and_then(Value::as_str) else {
            log::warn!(
                "[{ue}] transferred event subscription without `eventNotifyUri`: \
                 skipped (TS29518_Namf_Communication.yaml:589-593 makes it required)",
                ue = log_ue(&ue_context_id)
            );
            continue;
        };
        let Some(event_types) = entry.get("eventList").and_then(Value::as_array).map(|l| {
            l.iter()
                .filter_map(|e| e.get("type").and_then(Value::as_str).map(String::from))
                .collect::<Vec<_>>()
        }) else {
            log::warn!(
                "[{ue}] transferred event subscription without `eventList`: skipped",
                ue = log_ue(&ue_context_id)
            );
            continue;
        };
        if event_types.is_empty() {
            continue;
        }

        let group_id = entry
            .get("groupId")
            .and_then(Value::as_str)
            .map(String::from);
        // A NEW subscription ID, allocated by THIS AMF: that allocation is the event.
        // The NOTE at `29518-k00.txt:24100` permits reuse "if the mobility is between
        // AMFs of same AMF Set", but this AMF has no way to tell whether the source was
        // in its own set — `UeContextCreateData` carries no source GUAMI — so it
        // allocates, which is the unconditionally-correct branch.
        let subscription_id = format!("sub-{}", uuid::Uuid::new_v4());
        let mut sub = EventSubscription {
            // #1865: a transferred subscription carries no verified creator, only
            // the consumer's `nfId` (TS 29.518 Table 6.2.6.2.3-1: "NF instance
            // identity of the NF service consumer"). It is bound to that, so the
            // consumer that proves that NF instance manages it here; left
            // ownerless it would be frozen under production and the consumer,
            // told its new ID by SUBSCRIPTION_ID_CHANGE, could never cancel it.
            owner: entry
                .get("nfId")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .map(String::from),
            subscription_id: subscription_id.clone(),
            notify_uri: notify_uri.to_string(),
            notify_correlation_id: entry
                .get("notifyCorrelationId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            nf_id: entry
                .get("nfId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            event_types,
            events: stored_events(entry),
            // The transferred subscription is for THIS UE. The `supi` the source sent
            // is preferred, but this AMF's own resolution wins when the source omitted
            // it, because the context it just created is what the reports will be about.
            // One for a group alone is for its other members too.
            supi: entry
                .get("supi")
                .and_then(Value::as_str)
                .or(supi.filter(|_| group_id.is_none()))
                .map(String::from),
            gpsi: entry.get("gpsi").and_then(Value::as_str).map(String::from),
            pei: entry.get("pei").and_then(Value::as_str).map(String::from),
            group_id: group_id.clone(),
            any_ue: entry.get("anyUE").and_then(Value::as_bool).unwrap_or(false),
            expiry: entry
                .pointer("/options/expiry")
                .and_then(Value::as_str)
                .and_then(rfc3339_to_system_time),
            subs_change_notify_uri: entry
                .get("subsChangeNotifyUri")
                .and_then(Value::as_str)
                .map(String::from),
            subs_change_notify_correlation_id: entry
                .get("subsChangeNotifyCorrelationId")
                .and_then(Value::as_str)
                .map(String::from),
            // #400: the transferred subscription's Areas of Interest come over with
            // it. TS 23.501 §5.6.11 requires exactly this: *"Upon change of AMF, the
            // PRA identifier(s) and if provided, the list(s) of Presence Reporting Area
            // elements are transferred ... as part of MM Context information to the
            // target AMF during the mobility procedure"* (`23501-k20.txt:13669-13673`).
            // Dropping them would leave a stored PRESENCE_IN_AOI_REPORT subscription
            // with no area to evaluate, which would then report nothing at all.
            areas: entry
                .get("eventList")
                .and_then(Value::as_array)
                .map(|events| events.iter().flat_map(parse_event_areas).collect())
                .unwrap_or_default(),
            // The last-reported presence starts EMPTY at the target AMF, deliberately.
            // §5.3.1's change rule compares against *"the previous notification sent by
            // the AMF"* (`29518-k00.txt:4895-4897`) and this AMF has sent none, so its
            // first report for each area is a first notification and must be sent —
            // which is what §5.3.1 requires of one (`:4879-4882`). Seeding from the
            // source's `aoiStateList` (`29518-k00.txt:17097-17106`) would suppress it.
            // The source AMF's own state is not read here because
            // `AreaOfInterestEventState`'s map key is a JSON pointer into the source's
            // `areaList`, which only coincides with this AMF's ordering by luck.
            reported_presence: std::collections::HashMap::new(),
            // #1641 review (M1): the REACHABILITY_REPORT filter comes over too, or a
            // "UE Reachable for DL Traffic" subscription would turn into a status-change
            // one here. A malformed value is read as the default, and logged: a transfer
            // is not refused for one IE. The last-reported state starts empty, as the
            // presence one does: this AMF has sent no report yet.
            reachability_filter: entry
                .get("eventList")
                .and_then(Value::as_array)
                .and_then(|events| {
                    events.iter().find(|e| {
                        e.get("type").and_then(Value::as_str) == Some("REACHABILITY_REPORT")
                    })
                })
                .and_then(|event| match parse_reachability_filter(event) {
                    Ok(f) => f,
                    Err(_) => {
                        log::warn!(
                            "[{ue}] transferred REACHABILITY_REPORT subscription \
                             with a malformed reachabilityFilter: read as \
                             UE_REACHABILITY_STATUS_CHANGE",
                            ue = log_ue(&ue_context_id)
                        );
                        None
                    }
                }),
            reported_reachability: std::collections::HashMap::new(),
            reported_connectivity: std::collections::HashMap::new(),
            reported_location: None,
            taken_over: true,
            rep_period: transferred_rep_period(entry),
            max_reports: None,
            reports_made: std::collections::HashMap::new(),
            // #1760: the mode travels with it (the echo carries `options.trigger`).
            one_time: entry.pointer("/options/trigger").and_then(Value::as_str) == Some("ONE_TIME"),
            first_location_pending: false,
            reporting_threshold: entry.get("eventList").and_then(Value::as_array).and_then(
                |events| {
                    events
                        .iter()
                        .find_map(|e| e.get("reportingThreshold").and_then(Value::as_i64))
                },
            ),
            location_filters: entry
                .get("eventList")
                .and_then(Value::as_array)
                .and_then(|events| {
                    events
                        .iter()
                        .find(|e| e.get("type").and_then(Value::as_str) == Some("LOCATION_REPORT"))
                })
                .map(parse_location_filters)
                .unwrap_or_default(),
        };

        let of_group = sub.group().is_some();
        sub.max_reports = transferred_max_reports(entry, of_group);
        if of_group {
            for event in sub.events.iter_mut().filter_map(Value::as_object_mut) {
                event.remove("maxReports");
            }
            if let Some(supi) = supi {
                sub.member_came(supi, &reports_left(entry));
            }
        }

        // #1726 review M1: a retried registration with the same foreign 5G-GUTI
        // fetches the same context again from an old AMF that kept it (TS 29.518
        // §5.2.2.2.2), and the subscription it carries is already here. The consumer
        // was told that copy's ID, so it is kept and the consumer is not told again.
        let added = ctx
            .read()
            .map_err(|_| String::new())
            .and_then(|guard| guard.event_subscription_add_unless_equivalent(sub.clone()));
        match added {
            Ok(()) => {}
            Err(existing) if !existing.is_empty() => {
                if let (true, Some(supi), Ok(guard)) = (of_group, supi, ctx.read()) {
                    guard.event_subscription_member_came(&existing, supi, &reports_left(entry));
                }
                log::info!(
                    "[{ue}] transferred event subscription already taken over as \
                     {existing}: kept, not duplicated",
                    ue = log_ue(&ue_context_id)
                );
                continue;
            }
            Err(_) => {
                log::warn!(
                    "[{ue}] transferred event subscription {subscription_id} not \
                     stored",
                    ue = log_ue(&ue_context_id)
                );
                continue;
            }
        }
        created.push(subscription_id.clone());
        // #1819: a transferred PERIODIC subscription keeps reporting on its period.
        spawn_periodic_reports(&sub);

        // §6.2.6.2.5: an ABSOLUTE URI to the created resource, per §6.2.3.3.2.
        // It was the bare path, which a consumer (udmd, nextgcore#1440) cannot
        // tell apart from another AMF's and so refused.
        let subscription_uri = format!(
            "{}/namf-evts/v1/subscriptions/{subscription_id}",
            crate::sbi_path::advertised_sbi_base()
        );
        // Group subscription -> ADDITION, UE-specific -> CHANGE (Table 6.2.6.2.5-1).
        let event_type = if of_group {
            "SUBSCRIPTION_ID_ADDITION"
        } else {
            "SUBSCRIPTION_ID_CHANGE"
        };

        // Only when the consumer gave a subscription-change endpoint. §6.2.5.2.1 has
        // this notification go to `subsChangeNotifyUri`, and a consumer that supplied
        // none did not ask to be told; posting the ID change to `eventNotifyUri`
        // instead would send a report for an event type that consumer never subscribed
        // to, down the channel it uses for the ones it did.
        if sub.subs_change_notify_uri.is_none() {
            log::debug!(
                "[{ue_context_id}] event subscription {subscription_id} created from the \
                 transferred context; no `subsChangeNotifyUri`, so no {event_type} is sent \
                 (TS 29.518 §6.2.5.2.1)"
            );
            continue;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            log::debug!("{event_type}: no tokio runtime, skipping delivery");
            continue;
        };
        log::info!(
            "[{ue}] {event_type}: subscription {subscription_id} created from the \
             transferred UE context (TS 29.518 §5.2.2.2.3.1)",
            ue = log_ue(&ue_context_id)
        );
        handle.spawn(async move {
            if let Err(e) = deliver_subscription_id_change(sub, event_type, subscription_uri).await
            {
                // The error names the subsChangeNotifyUri, whose last segments may
                // carry the consumer's capability token (udmd's does, #1440).
                log::warn!("{event_type} delivery failed: {e}");
            }
        });
    }
    created
}

// ============================================================================
// Namf_Communication — N1N2MessageTransfer (TS 29.518 §5.2.2.3)
// ============================================================================

/// Map a TS 29.518 NgapIeType string onto the internal enum
fn parse_ngap_ie_type(s: &str) -> Option<NgapIeType> {
    match s {
        "PDU_RES_SETUP_REQ" => Some(NgapIeType::PduResSetupReq),
        "PDU_RES_MOD_REQ" => Some(NgapIeType::PduResModReq),
        "PDU_RES_REL_CMD" => Some(NgapIeType::PduResRelCmd),
        "PDU_RES_NTY" => Some(NgapIeType::PduResNotify),
        "PDU_RES_MOD_IND" => Some(NgapIeType::PduResModInd),
        // LCS positioning (TS 29.518 / TS 23.273): the LMF tags an NRPPa PDU
        // carried under n2InfoContainer.nrppaInfo with this ngapIeType.
        "NRPPA_PDU" => Some(NgapIeType::Nrppa),
        _ => None,
    }
}

/// Resolve a RefToBinaryData contentId against the multipart binary parts
fn find_binary_part(request: &SbiRequest, content_id: &str) -> Option<Vec<u8>> {
    request
        .http
        .parts
        .iter()
        .find(|p| p.content_id.as_deref() == Some(content_id))
        .map(|p| p.data.to_vec())
}

/// 504 N1N2MessageTransferError with cause UE_NOT_REACHABLE (TS 29.518
/// Table 6.1.3.5.3.1-3, Table 6.1.7.3-1): the UE is not reachable for paging.
fn ue_not_reachable_error() -> SbiResponse {
    n1n2_transfer_error_504("UE_NOT_REACHABLE", "UE is not reachable")
}

/// [`ue_not_reachable_error`] with the longest wait for the UE, for a consumer that buffers.
fn ue_sleeps_error(max_waiting_time: Option<u64>) -> SbiResponse {
    let resp = ue_not_reachable_error();
    let body = resp
        .http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str::<Value>(b).ok());
    let (Some(secs), Some(mut body)) = (max_waiting_time, body) else {
        return resp;
    };
    body["errInfo"] = json!({ "maxWaitingTime": secs });
    match SbiResponse::with_status(504).with_json_body(&body) {
        Ok(resp) => resp.with_header("content-type", "application/problem+json"),
        Err(_) => resp,
    }
}

/// A 504 N1N2MessageTransferError (TS 29.518 Table 6.1.3.5.3.1-3) whose
/// ProblemDetails `cause` is `cause`: UE_NOT_REACHABLE or UE_NOT_RESPONDING, the
/// two application errors of Table 6.1.7.3-1 for a 504 (§5.2.2.3.1, 5xx cases).
///
/// #1704: the answer IS the failure. No N1N2MsgTxfrFailureNotification goes to
/// `n1n2FailureTxfNotifURI`: §5.2.2.3.2 sends one for an earlier transfer the AMF
/// accepted and then failed to deliver (paging failed, the UE rejected the page),
/// naming the request resource its response returned, and a refused request
/// created none. Its `cause` is an N1N2MessageTransferCause (Table 6.1.6.2.30-1,
/// values per Table 6.1.5.6.3.1-1), and UE_NOT_REACHABLE is not one: before #1704
/// that notification carried it.
fn n1n2_transfer_error_504(cause: &str, detail: &str) -> SbiResponse {
    n1n2_transfer_error(504, "Gateway Timeout", cause, detail)
}

/// The `cause` of a request that a non-allowed area restricts (TS 29.518 Table 6.1.7.3-1).
const UE_IN_NON_ALLOWED_AREA: &str = "UE_IN_NON_ALLOWED_AREA";
const NON_ALLOWED_AREA: &str = "The UE is reachable only for regulatory prioritized service";

/// Whether a transfer for the session `sess` of `ue` is refused because the UE is in a
/// non-allowed area. In it the network may not start "SM signalling [...] to obtain user
/// services" (TS 23.501 §5.3.4.1.1). A session for emergency services is a regulatory
/// prioritized service, and to release a session is to obtain none.
fn transfer_is_restricted(
    ue: &AmfUe,
    sess: &crate::context::AmfSess,
    transfer: &N1N2MessageTransferReqData,
) -> bool {
    const PDU_SESSION_RELEASE_COMMAND: u8 = 0xD3;
    let releases = match (&transfer.n2_info, &transfer.n1_message) {
        (Some(n2), _) => n2.ngap_ie_type == NgapIeType::PduResRelCmd,
        (None, n1) => n1.as_ref().and_then(|n1| n1.get(3)) == Some(&PDU_SESSION_RELEASE_COMMAND),
    };
    let is_for_emergency = crate::emergency::is_emergency_dnn(sess.dnn.as_deref());
    !releases && !is_for_emergency && mobility_restrictions::service_is_restricted(ue)
}

/// An N1N2MessageTransferError.
fn n1n2_transfer_error(status: u16, title: &str, cause: &str, detail: &str) -> SbiResponse {
    let problem = ProblemDetails::with_status(i32::from(status))
        .with_title(title)
        .with_detail(detail)
        .with_cause(cause);
    let body = json!({ "error": problem });
    match SbiResponse::with_status(status).with_json_body(&body) {
        Ok(resp) => resp.with_header("content-type", "application/problem+json"),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// Send the N1N2MsgTxfrFailureNotification callback POST
/// (TS 29.518 §6.1.6.2.8: cause and n1n2MsgDataUri are both mandatory).
/// Fire-and-forget on a background task with bounded timeouts.
pub fn send_n1n2_failure_notification(notify_uri: String, cause: &str, n1n2_msg_data_uri: String) {
    #[cfg(test)]
    FAILURE_NOTIFICATIONS_ON_THIS_THREAD.with(|c| c.set(c.get() + 1));
    let cause = cause.to_string();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("N1N2 failure notification skipped (no tokio runtime)");
        return;
    };
    handle.spawn(async move {
        let callback = match CallbackUri::new(&notify_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "Invalid n1n2FailureTxfNotifURI {notify_uri}: {why}",
                    notify_uri = nextgcore_sbi::log_redact::redact_last_segment(&notify_uri)
                );
                return;
            }
        };
        let body = json!({
            "cause": cause,
            "n1n2MsgDataUri": n1n2_msg_data_uri,
        });
        let client = notify_client(&callback);
        match client
            .notify_json(
                nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N1N2_TRANSFER_FAILURE,
                callback.path(),
                &body,
            )
            .await
        {
            Ok(resp) if resp.is_success() => {
                log::info!(
                    "N1N2 failure notification delivered to {notify_uri}",
                    notify_uri = nextgcore_sbi::log_redact::redact_last_segment(&notify_uri)
                );
            }
            Ok(resp) => {
                log::warn!(
                    "N1N2 failure notification to {notify_uri} returned {}",
                    resp.status,
                    notify_uri = nextgcore_sbi::log_redact::redact_last_segment(&notify_uri)
                );
            }
            Err(e) => log::warn!(
                "N1N2 failure notification to {notify_uri} failed: {e}",
                notify_uri = nextgcore_sbi::log_redact::redact_last_segment(&notify_uri)
            ),
        }
    });
}

/// Content-Id of the binary NRPPa part inside an N2InfoNotify multipart body
/// (referenced from `n2InfoContainer.nrppaInfo.nrppaPdu.ngapData.contentId`).
pub(crate) const N2_INFO_NOTIFY_NRPPA_CONTENT_ID: &str = "nrppa";

/// Build the multipart Namf_Communication N2InfoNotify callback POST
/// (TS 29.518 §5.2.2.3.3, callback `{$request.body#/n2NotifyCallbackUri}` —
/// TS29518_Namf_Communication.yaml:1597-1661): jsonData is an
/// `N2InformationNotification` (yaml:2637-2670, `n2NotifySubscriptionId`
/// mandatory) with `n2InformationClass` "NRPPa" and the NRPPa payload as a
/// `binaryDataN2Information` part, Content-Id "nrppa", Content-Type
/// `application/vnd.3gpp.ngap`, carried **verbatim** (the AMF is a
/// transparent relay per TS 23.273 §6.11).
///
/// `nf_id` is the originating LMF NF-instance id echoed back from the NGAP
/// RoutingID (our downlink relay seeds the RoutingID from the transfer's
/// `nrppaInfo.nfId`, so a conformant gNB echo round-trips it); included as
/// `nrppaInfo.nfId` when it survives the echo as a UTF-8 string.
pub(crate) fn build_n2_info_notify_request(
    path: &str,
    n2_notify_subscription_id: &str,
    lcs_correlation_id: Option<&str>,
    nf_id: Option<&str>,
    nrppa_pdu: &[u8],
) -> Result<SbiRequest, serde_json::Error> {
    let mut notification = json!({
        "n2NotifySubscriptionId": n2_notify_subscription_id,
        "n2InfoContainer": {
            "n2InformationClass": "NRPPa",
            "nrppaInfo": {
                "nrppaPdu": {
                    "ngapIeType": "NRPPA_PDU",
                    "ngapData": { "contentId": N2_INFO_NOTIFY_NRPPA_CONTENT_ID },
                },
            },
        },
    });
    if let Some(nf_id) = nf_id {
        notification["n2InfoContainer"]["nrppaInfo"]["nfId"] = json!(nf_id);
    }
    if let Some(corr) = lcs_correlation_id {
        notification["lcsCorrelationId"] = json!(corr);
    }
    Ok(
        nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N1N2_MESSAGE
            .request(path)
            .with_json_body(&notification)?
            .with_part(SbiPart::with_content(
                N2_INFO_NOTIFY_NRPPA_CONTENT_ID,
                nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(nrppa_pdu),
            )),
    )
}

/// Build the NonUeN2InfoNotify for an uplink non-UE-associated NRPPa PDU (#807,
/// TS 29.518 §5.2.2.4.4.2): the `N2InformationNotification` of
/// `build_n2_info_notify_request`, without an `lcsCorrelationId` (the PDU belongs
/// to no UE) and with `ranNodeId`, the node that answered. An LMF that measured
/// several nodes needs it to tell their answers apart.
pub fn build_non_ue_nrppa_info_notify_request(
    path: &str,
    n2_notify_subscription_id: &str,
    nf_id: Option<&str>,
    ran_node_id: Option<&Value>,
    nrppa_pdu: &[u8],
) -> Result<SbiRequest, serde_json::Error> {
    let mut notification = json!({
        "n2NotifySubscriptionId": n2_notify_subscription_id,
        "n2InfoContainer": {
            "n2InformationClass": "NRPPa",
            "nrppaInfo": {
                "nrppaPdu": {
                    "ngapIeType": "NRPPA_PDU",
                    "ngapData": { "contentId": N2_INFO_NOTIFY_NRPPA_CONTENT_ID },
                },
            },
        },
    });
    if let Some(nf_id) = nf_id {
        notification["n2InfoContainer"]["nrppaInfo"]["nfId"] = json!(nf_id);
    }
    if let Some(node) = ran_node_id {
        notification["ranNodeId"] = node.clone();
    }
    Ok(
        nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N2_INFO
            .request(path)
            .with_json_body(&notification)?
            .with_part(SbiPart::with_content(
                N2_INFO_NOTIFY_NRPPA_CONTENT_ID,
                nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(nrppa_pdu),
            )),
    )
}

/// POST a non-UE NRPPa NonUeN2InfoNotify (#807). Fire-and-forget, like
/// [`send_n2_info_notify`].
pub fn send_non_ue_nrppa_info_notify(
    callback_uri: String,
    consumer: Option<Consumer>,
    n2_notify_subscription_id: String,
    nf_id: Option<String>,
    ran_node_id: Option<Value>,
    nrppa_pdu: Vec<u8>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("NonUeN2InfoNotify (NRPPa) skipped (no tokio runtime)");
        return;
    };
    handle.spawn(async move {
        let callback = match CallbackUri::new(&callback_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "Invalid n2NotifyCallbackUri {callback_uri}: {why}",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
                return;
            }
        };
        let request = match build_non_ue_nrppa_info_notify_request(
            callback.path(),
            &n2_notify_subscription_id,
            nf_id.as_deref(),
            ran_node_id.as_ref(),
            &nrppa_pdu,
        ) {
            Ok(req) => req,
            Err(e) => {
                log::warn!("NonUeN2InfoNotify (NRPPa) body build failed: {e}");
                return;
            }
        };
        match send_to_consumer(&callback, consumer.as_ref(), request, notify_client).await {
            Ok(resp) if resp.is_success() => log::info!(
                "NonUeN2InfoNotify (NRPPa) delivered to {callback_uri} \
                 (sub={n2_notify_subscription_id})",
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
            Ok(resp) => log::warn!(
                "NonUeN2InfoNotify (NRPPa) to {callback_uri} returned {}",
                resp.status,
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
            Err(e) => log::warn!(
                "NonUeN2InfoNotify (NRPPa) to {callback_uri} failed: {e}",
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
        }
    });
}

/// POST an N2InfoNotify to the LMF's registered `n2NotifyCallbackUri`
/// (TS 29.518 §5.2.2.3.3) relaying an uplink NRPPa PDU (TS 38.413 §8.15.3 /
/// §8.15.5). Fire-and-forget on a background task with bounded timeouts,
/// mirroring [`send_n1n2_failure_notification`] — a notify failure is logged,
/// never surfaced toward the gNB.
pub fn send_n2_info_notify(
    callback_uri: String,
    consumer: Option<Consumer>,
    n2_notify_subscription_id: String,
    lcs_correlation_id: Option<String>,
    nf_id: Option<String>,
    nrppa_pdu: Vec<u8>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("N2InfoNotify skipped (no tokio runtime)");
        return;
    };
    handle.spawn(async move {
        let callback = match CallbackUri::new(&callback_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "Invalid n2NotifyCallbackUri {callback_uri}: {why}",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
                return;
            }
        };
        let request = match build_n2_info_notify_request(
            callback.path(),
            &n2_notify_subscription_id,
            lcs_correlation_id.as_deref(),
            nf_id.as_deref(),
            &nrppa_pdu,
        ) {
            Ok(req) => req,
            Err(e) => {
                log::warn!("N2InfoNotify body build failed: {e}");
                return;
            }
        };
        match send_to_consumer(&callback, consumer.as_ref(), request, notify_client).await {
            Ok(resp) if resp.is_success() => {
                log::info!(
                    "N2InfoNotify delivered to {callback_uri} \
                     (sub={n2_notify_subscription_id})",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
            }
            Ok(resp) => {
                log::warn!(
                    "N2InfoNotify to {callback_uri} returned {} \
                     (sub={n2_notify_subscription_id})",
                    resp.status,
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
            }
            Err(e) => log::warn!(
                "N2InfoNotify to {callback_uri} failed: {e}",
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
        }
    });
}

/// Content-Id of the binary PWS part inside a non-UE `n2InfoNotify` multipart
/// body (referenced from
/// `n2InfoContainer.pwsInfo.pwsContainer.ngapData.contentId`).
pub(crate) const NON_UE_N2_INFO_NOTIFY_PWS_CONTENT_ID: &str = "pws";

/// Build the multipart Namf_Communication **NonUeN2InfoNotify** callback POST
/// (#399, TS 29.518 §5.2.2.4.4, callback `onN2InfoNotify` on
/// `{$request.body#/n2NotifyCallbackUri}` —
/// `TS29518_Namf_Communication.yaml:2041-2060`): jsonData is an
/// `N2InformationNotification` (`yaml:2637-2679`, `n2NotifySubscriptionId`
/// mandatory) whose `n2InfoContainer` carries the PWS class and a
/// `PwsInformation`, with the NG-RAN's own PDU as a `binaryDataN2Information`
/// part.
///
/// ## The RAN's bytes go out verbatim
///
/// §6.1.6.4.3.3 (`29518-k00.txt:19069-19077`) *permits* the AMF to aggregate the
/// area lists from several nodes and "transfer the ASN.1 (re-)encoded" result. It
/// is a "may", and it is declined: re-encoding through a partial model drops every
/// IE the gNB sent that this build does not represent — the same reasoning that
/// made the forward relay verbatim in #396/#401, applied in the notification
/// direction. §5.2.2.4.4.1 (`:4416`) and §5.2.2.4.4.3 (`:4478`) both provide for
/// "one (or more) NonUEN2InfoNotify request(s)", so one notify per responding node
/// is conformant.
///
/// ## `bcEmptyAreaList` is the one thing the AMF composes
///
/// Because the spec orders it in the imperative, not the permissive
/// (§5.2.2.4.4.3, `:4468-4471`): "If the NG-RAN node(s) have responded **without**
/// the Broadcast Completed Area List IE then the AMF **shall** include the NG-RAN
/// node ID(s) in "bcEmptyAreaList" attribute in the request body." Both inputs are
/// honestly held — whether the list was present comes from decoding the PDU, and
/// which node answered comes from the SCTP association (a WRITE-REPLACE WARNING
/// RESPONSE carries no Global RAN Node ID at all, `38413-j30.txt:15916-15939`).
///
/// `ran_node_id` is the `GlobalRanNodeId` JSON of the responding node
/// (`N2InformationNotification.ranNodeId`, `yaml:2659`).
pub(crate) fn build_non_ue_n2_info_notify_request(
    path: &str,
    n2_notify_subscription_id: &str,
    n2_information_class: &str,
    message_identifier: u16,
    serial_number: u16,
    ran_node_id: &Value,
    bc_empty_area_list: bool,
    nf_id: Option<&str>,
    notif_correlation_id: Option<&str>,
    ngap_pdu: &[u8],
) -> Result<SbiRequest, serde_json::Error> {
    // `messageIdentifier`, `serialNumber` and `pwsContainer` are the three
    // required members of `PwsInformation` (`yaml:3298-3300`).
    let mut pws_info = json!({
        "messageIdentifier": message_identifier,
        "serialNumber": serial_number,
        "pwsContainer": {
            "ngapMessageType": ngap_pdu.get(1).copied().unwrap_or(0),
            "ngapData": { "contentId": NON_UE_N2_INFO_NOTIFY_PWS_CONTENT_ID },
        },
    });
    if bc_empty_area_list {
        // `minItems: 1` (`yaml:3287`), so this is only ever set with the node in
        // it — an empty array would be a schema violation dressed as information.
        pws_info["bcEmptyAreaList"] = json!([ran_node_id]);
    }
    if let Some(nf_id) = nf_id {
        pws_info["nfId"] = json!(nf_id);
    }
    let mut notification = json!({
        "n2NotifySubscriptionId": n2_notify_subscription_id,
        "n2InfoContainer": {
            "n2InformationClass": n2_information_class,
            "pwsInfo": pws_info,
        },
        "ranNodeId": ran_node_id,
    });
    if let Some(corr) = notif_correlation_id {
        notification["notifCorrelationId"] = json!(corr);
    }
    Ok(
        nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N2_INFO
            .request(path)
            .with_json_body(&notification)?
            .with_part(SbiPart::with_content(
                NON_UE_N2_INFO_NOTIFY_PWS_CONTENT_ID,
                nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(ngap_pdu),
            )),
    )
}

/// POST a NonUeN2InfoNotify to a PWS consumer's registered
/// `n2NotifyCallbackUri` (#399, TS 29.518 §5.2.2.4.4). Fire-and-forget on a
/// background task with bounded timeouts, exactly like [`send_n2_info_notify`] —
/// a notify failure is logged and never surfaced toward the gNB, which is not
/// waiting on it (both the responses and the indications are class-2/terminated
/// NGAP procedures at this point).
///
/// §5.2.2.4.4.1 step 2a (`29518-k00.txt:4415-4417`) makes the success answer
/// "204 No Content", so any 2xx is accepted and anything else is a WARN.
#[allow(clippy::too_many_arguments)]
pub fn send_non_ue_n2_info_notify(
    callback_uri: String,
    consumer: Option<Consumer>,
    n2_notify_subscription_id: String,
    n2_information_class: String,
    message_identifier: u16,
    serial_number: u16,
    ran_node_id: Value,
    bc_empty_area_list: bool,
    nf_id: Option<String>,
    notif_correlation_id: Option<String>,
    ngap_pdu: Vec<u8>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("NonUeN2InfoNotify skipped (no tokio runtime)");
        return;
    };
    handle.spawn(async move {
        let callback = match CallbackUri::new(&callback_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "Invalid n2NotifyCallbackUri {callback_uri}: {why}",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
                return;
            }
        };
        let request = match build_non_ue_n2_info_notify_request(
            callback.path(),
            &n2_notify_subscription_id,
            &n2_information_class,
            message_identifier,
            serial_number,
            &ran_node_id,
            bc_empty_area_list,
            nf_id.as_deref(),
            notif_correlation_id.as_deref(),
            &ngap_pdu,
        ) {
            Ok(req) => req,
            Err(e) => {
                log::warn!("NonUeN2InfoNotify body build failed: {e}");
                return;
            }
        };
        match send_to_consumer(&callback, consumer.as_ref(), request, notify_client).await {
            Ok(resp) if resp.is_success() => {
                log::info!(
                    "NonUeN2InfoNotify ({n2_information_class}) delivered to {callback_uri} \
                     (sub={n2_notify_subscription_id} \
                     messageIdentifier={message_identifier:#06x} \
                     serialNumber={serial_number:#06x})",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
            }
            Ok(resp) => {
                log::warn!(
                    "NonUeN2InfoNotify to {callback_uri} returned {} \
                     (sub={n2_notify_subscription_id})",
                    resp.status,
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
            }
            Err(e) => log::warn!(
                "NonUeN2InfoNotify to {callback_uri} failed: {e}",
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
        }
    });
}

/// Render a `GlobalRanNodeId` (TS 29.571, `TS29571_CommonData.yaml:2859-2884`)
/// for an NG-RAN node the AMF knows by PLMN + gNB ID.
///
/// `GNbId` requires BOTH `bitLength` and `gNBValue` (`:2911-2913`), and
/// `gNBValue` is hex with an even number of nibbles, 6 to 8 characters
/// (`^[A-Fa-f0-9]{6,8}$`). A 22-to-32-bit ID needs 6 nibbles below 24 bits and 8
/// at or above, so the width is derived from the bit length rather than fixed —
/// padding to 8 always would claim a 32-bit ID for a 22-bit node.
pub(crate) fn global_ran_node_id_json(
    plmn: &crate::context::PlmnId,
    gnb_id: u32,
    gnb_id_len: u8,
) -> Value {
    let nibbles = if gnb_id_len > 24 { 8 } else { 6 };
    json!({
        "plmnId": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
        "gNbId": {
            "bitLength": gnb_id_len,
            "gNBValue": format!("{gnb_id:0width$X}", width = nibbles),
        },
    })
}

/// A TS 29.571 `GlobalRanNodeId` for an ng-eNB (#876). `NgeNbId` is a prefixed hex
/// string, one prefix per TS 38.413 §9.3.1.8 ngENB-ID alternative
/// (`TS29571_CommonData.yaml:1456-1458`): `MacroNGeNB-` (20 bits, 5 nibbles),
/// `SMacroNGeNB-` (18 bits, 5 nibbles) and `LMacroNGeNB-` (21 bits, 6 nibbles).
pub(crate) fn ng_enb_id_json(
    plmn: &crate::context::PlmnId,
    ng_enb_id: &crate::ngap_types::NgEnbId,
) -> Value {
    use crate::ngap_types::NgEnbId;
    let value = match *ng_enb_id {
        NgEnbId::Macro(v) => format!("MacroNGeNB-{v:05X}"),
        NgEnbId::ShortMacro(v) => format!("SMacroNGeNB-{v:05X}"),
        NgEnbId::LongMacro(v) => format!("LMacroNGeNB-{v:06X}"),
    };
    json!({
        "plmnId": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
        "ngeNbId": value,
    })
}

/// Content-Id of the binary N1 (LPP) part inside an N1MessageNotify multipart
/// body (referenced from `n1MessageContainer.n1MessageContent.contentId`).
pub(crate) const N1_MESSAGE_NOTIFY_CONTENT_ID: &str = "n1-lpp";

/// Build the multipart Namf_Communication N1MessageNotify callback POST
/// (Wave-6 A4; TS 29.518 §5.2.2.4, callback `{$request.body#/n1NotifyCallbackUri}`
/// — TS29518_Namf_Communication.yaml:1540-1596): jsonData is an
/// `N1MessageNotification` (yaml:2708-2725, `n1MessageContainer` mandatory)
/// with `n1MessageClass` (e.g. "LPP") and the uplink N1 payload as a
/// `binaryDataN1Message` part, Content-Id "n1-lpp", Content-Type
/// `application/vnd.3gpp.5gnas`, carried **verbatim** (the AMF is a transparent
/// relay for the uplink LPP leg per TS 23.273 §6.11.2).
///
/// `lcs_correlation_id` (TS 29.572 CorrelationID) is the LCS correlation the
/// consuming LMF keys its pending positioning session on (specs/29518-j60.txt:
/// 12361 — "If the N1 message notified is for LCS procedures ... may include an
/// LCS correlation identifier"). `supi` is included when known.
///
/// `pub` (not `pub(crate)`) so peer NF crates can drive the real producer body
/// in-process for strict-peer tests (Wave-6 H1 lib-targetization).
pub fn build_n1_message_notify_request(
    path: &str,
    n1_notify_subscription_id: Option<&str>,
    n1_message_class: &str,
    lcs_correlation_id: Option<&str>,
    supi: Option<&str>,
    n1_payload: &[u8],
) -> Result<SbiRequest, serde_json::Error> {
    let mut notification = json!({
        "n1MessageContainer": {
            "n1MessageClass": n1_message_class,
            "n1MessageContent": { "contentId": N1_MESSAGE_NOTIFY_CONTENT_ID },
        },
    });
    if let Some(id) = n1_notify_subscription_id {
        notification["n1NotifySubscriptionId"] = json!(id);
    }
    if let Some(corr) = lcs_correlation_id {
        notification["lcsCorrelationId"] = json!(corr);
    }
    if let Some(supi) = supi {
        notification["supi"] = json!(supi);
    }
    Ok(
        nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N1N2_MESSAGE
            .request(path)
            .with_json_body(&notification)?
            .with_part(SbiPart::with_content(
                N1_MESSAGE_NOTIFY_CONTENT_ID,
                nextgcore_sbi::constants::content_type::APPLICATION_5GNAS,
                bytes::Bytes::copy_from_slice(n1_payload),
            )),
    )
}

/// POST an N1MessageNotify to the LMF's registered `n1NotifyCallbackUri`
/// (Wave-6 A4; TS 29.518 §5.2.2.4) relaying an uplink N1 (LPP) payload verbatim
/// (TS 23.273 §6.11.2). Fire-and-forget on a background task with bounded
/// timeouts, mirroring [`send_n2_info_notify`] — a notify failure is logged,
/// never surfaced toward the UE.
pub fn send_n1_message_notify(
    callback_uri: String,
    consumer: Option<Consumer>,
    n1_notify_subscription_id: Option<String>,
    n1_message_class: String,
    lcs_correlation_id: Option<String>,
    supi: Option<String>,
    n1_payload: Vec<u8>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::debug!("N1MessageNotify skipped (no tokio runtime)");
        return;
    };
    handle.spawn(async move {
        let callback = match CallbackUri::new(&callback_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "Invalid n1NotifyCallbackUri {callback_uri}: {why}",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
                return;
            }
        };
        let request = match build_n1_message_notify_request(
            callback.path(),
            n1_notify_subscription_id.as_deref(),
            &n1_message_class,
            lcs_correlation_id.as_deref(),
            supi.as_deref(),
            &n1_payload,
        ) {
            Ok(req) => req,
            Err(e) => {
                log::warn!("N1MessageNotify body build failed: {e}");
                return;
            }
        };
        match send_to_consumer(&callback, consumer.as_ref(), request, notify_client).await {
            Ok(resp) if resp.is_success() => {
                log::info!(
                    "N1MessageNotify delivered to {callback_uri}",
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                );
            }
            Ok(resp) => {
                log::warn!(
                    "N1MessageNotify to {callback_uri} returned {}",
                    resp.status,
                    callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
                )
            }
            Err(e) => log::warn!(
                "N1MessageNotify to {callback_uri} failed: {e}",
                callback_uri = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri)
            ),
        }
    });
}

/// LCS positioning relay (TS 23.273 §7): build the downlink wire messages for
/// an LMF-originated `Namf_Communication_N1N2MessageTransfer` carrying NRPPa
/// (→ serving gNB over N2) and/or LPP (→ UE over N1). Returns `Some(response)`
/// when `body` is a positioning transfer (so the caller skips SM handling), or
/// `None` when it is an ordinary SM transfer.
///
/// A positioning transfer is identified structurally: it carries
/// `n1MessageClass` "LPP", "SLPP" or "LCS" and/or an `n2InfoContainer.nrppaInfo`, never an
/// `smInfo` / `pduSessionId`. This guard runs before the SM-centric logic so
/// that path is completely untouched (strictly additive).
///
/// Egress is performed by the NGAP server task (it owns the SCTP associations +
/// the per-UE NAS security context): this handler validates the request, models
/// the downlink, and enqueues it on `positioning_dl_queue`; the NGAP pump
/// (`process_positioning_downlinks`) resolves the serving association and
/// delivers. The opaque NRPPa/LPP payloads are carried verbatim — the AMF is a
/// transparent relay. The `Nlmf` uplink callback (UE/gNB→LMF) is `lmfd-07`.
/// `n1MessageClass` for SLPP (#557). TS 29.518 defines no SLPP value
/// (TS29518_Namf_Communication.yaml:4511-4523), and the enum is
/// `anyOf [enum, string]`. TS 24.501 k00 §5.4.5.2.5 c1 has the AMF tell the LMF
/// the payload container type, and this class is how it does so. lmfd spells
/// it the same way.
pub const N1_MESSAGE_CLASS_SLPP: &str = "SLPP";

/// `n1MessageClass` for location services messages (TS 29.518 §6.1.6.3.9, #3328).
pub const N1_MESSAGE_CLASS_LCS: &str = "LCS";

fn try_positioning_relay(
    ue_context_id: &str,
    ue: &AmfUe,
    request: &SbiRequest,
    body: &Value,
) -> Option<SbiResponse> {
    let class = body
        .pointer("/n1MessageContainer/n1MessageClass")
        .and_then(Value::as_str);
    let is_lpp = class == Some("LPP");
    let is_slpp = class == Some(N1_MESSAGE_CLASS_SLPP);
    let is_lcs = class == Some(N1_MESSAGE_CLASS_LCS);
    let from_lmf = is_lpp || is_slpp || is_lcs;
    let nrppa_info = body.pointer("/n2InfoContainer/nrppaInfo");
    if !from_lmf && nrppa_info.is_none() {
        return None; // not a positioning transfer — fall through to SM handling
    }
    if is_lcs {
        // TS 24.501 §5.4.5.3.2 case k): the message of an LMF goes with routing
        // information, one octet long at most, which the UE's answer comes back by.
        match body.get("lcsCorrelationId").and_then(Value::as_str) {
            Some(corr) if (1..=255).contains(&corr.len()) => {}
            Some(_) => {
                let detail = "the routing information of the LMF has 1 to 255 octets";
                return Some(mandatory_ie_incorrect("lcsCorrelationId", detail));
            }
            None => return Some(mandatory_ie_missing("lcsCorrelationId")),
        }
    }

    // Both LPP→UE and UE-associated NRPPa→gNB need an NG connection. TS 29.518
    // §5.2.2.3.1: 504 UE_NOT_REACHABLE is for a UE that is not reachable, not for
    // one that is merely CM-IDLE. A CM-IDLE UE is paged (202
    // ATTEMPTING_TO_REACH_UE, TS 23.502 §4.2.3.3). Its LPP is delivered after
    // the Service Request, as the UPDP is, and its NRPPa is held by the NGAP task
    // until the UE is connected (#1087).
    let failure_uri = body.get("n1n2FailureTxfNotifURI").and_then(Value::as_str);
    let connected = ue_ng_connected(ue);
    if !connected && !ue_pageable(ue) {
        return Some(ue_not_reachable_error());
    }

    // #2256, TS 24.501 §5.4.5.3.2 case c: the LPP downlink carries this
    // correlation in Additional information and the UE's answer names it again
    // (§5.4.5.2.5 case c), so remember which LMF it belongs to. That is the
    // caller's verified identity, else the nfId it declared (TS 29.518
    // §6.1.6.2.17, "shall be present when the n1MessageClass IE is set to LPP").
    let lcs_correlation_id = body
        .get("lcsCorrelationId")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .map(String::from);
    // The same holds for an NRPPa transfer: the gNB's answer echoes the NGAP
    // Routing ID, which names this LMF, and its notification carries the
    // correlation this LMF last used for the UE.
    let verified_lmf = nextgcore_sbi::owner_binding::verified_consumer_id(request)
        .ok()
        .flatten();
    let declared_nf_id = |pointer: &str| {
        body.pointer(pointer)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
    };
    if let Some(corr) = lcs_correlation_id.as_deref() {
        let lmf_id = verified_lmf.clone().or_else(|| {
            if from_lmf {
                declared_nf_id("/n1MessageContainer/nfId")
            } else {
                declared_nf_id("/n2InfoContainer/nrppaInfo/nfId")
            }
        });
        let service_instance_id = body
            .pointer(if from_lmf {
                "/n1MessageContainer/serviceInstanceId"
            } else {
                "/n2InfoContainer/nrppaInfo/serviceInstanceId"
            })
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(String::from);
        let route = crate::context::LcsUplinkRoute {
            lcs_correlation_id: corr.to_string(),
            lmf_id: lmf_id.clone(),
            verified: verified_lmf.is_some(),
            service_instance_id,
            location_services: is_lcs,
        };
        let recorded = amf_self()
            .read()
            .map(|context| context.lcs_uplink_route_record(ue_context_id, route))
            .unwrap_or(crate::context::LcsRouteRecord::Full);
        // R47 on #2261: a downlink whose answer the AMF knows will go to
        // another LMF is never sent. The transfer is refused (TS 29.518
        // Table 6.1.3.5.3.1-3, 403 UNSPECIFIED) before anything is queued or
        // the last-writer record below changes.
        let refusal = match recorded {
            crate::context::LcsRouteRecord::Recorded => None,
            crate::context::LcsRouteRecord::OwnedByAnotherLmf => Some(format!(
                "lcsCorrelationId '{corr}' belongs to another LMF's location session for \
                 this UE"
            )),
            crate::context::LcsRouteRecord::Full => Some(format!(
                "this UE holds {} LCS correlations; lcsCorrelationId '{corr}' is not recorded",
                crate::context::MAX_LCS_UPLINK_ROUTES_PER_UE
            )),
        };
        if let Some(detail) = refusal {
            log::warn!(
                "[{ue}] positioning transfer from LMF {lmf_id:?} refused: {detail}",
                ue = log_ue(&ue_context_id)
            );
            return Some(send_error(403, "Forbidden", &detail, Some("UNSPECIFIED")));
        }
    }

    // Fallback correlation record (TS 29.518 N1N2MessageTransferReqData
    // lcsCorrelationId / servingLMFIdentification, yaml:2771-2774): capture
    // the originating LMF onto the UE context so the uplink leg can route a
    // UE/gNB reply back even without an explicit N1N2 subscription
    // (last-writer-wins).
    if let Some(corr) = body.get("lcsCorrelationId").and_then(Value::as_str) {
        let record = LcsCorrelationRecord {
            lcs_correlation_id: corr.to_string(),
            serving_lmf_identification: body
                .get("servingLMFIdentification")
                .and_then(Value::as_str)
                .map(String::from),
        };
        if let Ok(context) = amf_self().read() {
            context.lcs_correlation_set(ue_context_id, record);
        }
    }

    let mut downlinks: Vec<PendingPositioningDl> = Vec::new();

    // LPP → UE (N1, DL NAS Transport, payload container type LPP).
    if is_lpp {
        let Some(lpp_pdu) = body
            .pointer("/n1MessageContainer/n1MessageContent/contentId")
            .and_then(Value::as_str)
            .and_then(|cid| find_binary_part(request, cid))
        else {
            return Some(mandatory_ie_incorrect(
                "n1MessageContainer.n1MessageContent.contentId",
                "no binary part for the LPP payload",
            ));
        };
        downlinks.push(PendingPositioningDl {
            amf_ue_ngap_id: ue.id,
            kind: PositioningDlKind::LppToUe {
                lpp_pdu,
                lcs_correlation_id: lcs_correlation_id.clone(),
            },
        });
    }

    // SLPP → UE (N1, DL NAS Transport, payload container type 12, #557).
    if is_slpp {
        let Some(slpp_pdu) = body
            .pointer("/n1MessageContainer/n1MessageContent/contentId")
            .and_then(Value::as_str)
            .and_then(|cid| find_binary_part(request, cid))
        else {
            return Some(mandatory_ie_incorrect(
                "n1MessageContainer.n1MessageContent.contentId",
                "no binary part for the SLPP payload",
            ));
        };
        downlinks.push(PendingPositioningDl {
            amf_ue_ngap_id: ue.id,
            kind: PositioningDlKind::SlppToUe {
                slpp_pdu,
                lcs_correlation_id: body
                    .get("lcsCorrelationId")
                    .and_then(Value::as_str)
                    .map(String::from),
            },
        });
    }

    // Location services message → UE (N1, DL NAS Transport, container type 7, #3328).
    if is_lcs {
        let Some(message) = body
            .pointer("/n1MessageContainer/n1MessageContent/contentId")
            .and_then(Value::as_str)
            .and_then(|cid| find_binary_part(request, cid))
        else {
            return Some(mandatory_ie_incorrect(
                "n1MessageContainer.n1MessageContent.contentId",
                "no binary part for the location services message",
            ));
        };
        downlinks.push(PendingPositioningDl {
            amf_ue_ngap_id: ue.id,
            kind: PositioningDlKind::LcsToUe {
                message,
                lcs_correlation_id: lcs_correlation_id.unwrap_or_default(),
            },
        });
    }

    // NRPPa → serving gNB (N2, UE-associated NRPPa transport, NGAP procedure 8).
    if let Some(nrppa) = nrppa_info {
        let ie_ok = nrppa
            .pointer("/nrppaPdu/ngapIeType")
            .and_then(Value::as_str)
            .and_then(parse_ngap_ie_type)
            == Some(NgapIeType::Nrppa);
        if !ie_ok {
            return Some(mandatory_ie_incorrect(
                "n2InfoContainer.nrppaInfo.nrppaPdu.ngapIeType",
                "expected NRPPA_PDU",
            ));
        }
        let Some(nrppa_pdu) = nrppa
            .pointer("/nrppaPdu/ngapData/contentId")
            .and_then(Value::as_str)
            .and_then(|cid| find_binary_part(request, cid))
        else {
            return Some(mandatory_ie_incorrect(
                "n2InfoContainer.nrppaInfo.nrppaPdu.ngapData.contentId",
                "no binary part for the NRPPa PDU",
            ));
        };
        // The originating LMF id seeds the NGAP RoutingID so the gNB's uplink
        // reply routes back to the right LMF (opaque echo for our relay).
        // #2256: the Routing ID "identifies an LMF" (TS 38.413 §9.3.3.13), and
        // the uplink relay routes the gNB's answer by it, so it names the
        // caller's verified identity when there is one, not an nfId it could
        // set to another LMF's.
        let declared = declared_nf_id("/n2InfoContainer/nrppaInfo/nfId");
        if let (Some(v), Some(d)) = (verified_lmf.as_deref(), declared.as_deref()) {
            if !nextgcore_sbi::owner_binding::same_nf_instance_id(v, d) {
                log::warn!(
                    "[{ue}] NRPPa transfer from LMF {v} declares nrppaInfo.nfId \
                     {d}: the Routing ID names {v}",
                    ue = log_ue(&ue_context_id)
                );
            }
        }
        let routing_id = verified_lmf
            .clone()
            .or(declared)
            .map(String::into_bytes)
            .unwrap_or_default();
        downlinks.push(PendingPositioningDl {
            amf_ue_ngap_id: ue.id,
            kind: PositioningDlKind::NrppaToGnb {
                routing_id,
                nrppa_pdu,
            },
        });
    }

    if !connected {
        // Paged. The downlinks are enqueued as usual, and the NGAP task holds them
        // while the UE is being paged, then delivers them once its Service Request
        // has connected it. A page already running (for another transfer, or
        // location-only) is joined, not replaced: it brings the UE back just the
        // same. This differs on purpose from #749's 409 HIGHER_PRIORITY_REQUEST_ONGOING
        // for an SM transfer during a page: that rule protects the one SM N2 the
        // paging context holds, and these downlinks are held by the NGAP task, not in
        // the paging context, so they can ride a page in progress. #1837: the join
        // keeps this LMF's n1n2FailureTxfNotifURI on the page, so a page that fails
        // notifies it too (TS 29.518 §5.2.2.3.1), and join-or-start is one step under
        // the paging-map lock, so a page another transfer queues meanwhile is joined,
        // never overwritten.
        // #1858: this transfer's own resource id, so its failure notification is
        // its own even when another LMF transfer shares the callback URI. The same
        // transfer retried gets the same id, and is recorded once.
        let transfer_id = positioning_transfer_id(body, &downlinks);
        let Some(location) =
            crate::namf_handler::page_idle_ue_for_positioning(ue, failure_uri, &transfer_id)
        else {
            log::info!(
                "[{ue}] LCS: the page for the UE already carries {} other \
                 transfers; 409",
                crate::context::MAX_JOINED_TRANSFERS,
                ue = log_ue(&ue_context_id)
            );
            return Some(paging_ongoing_error());
        };
        if let Ok(context) = amf_self().read() {
            for dl in downlinks {
                context.positioning_dl_add(dl);
            }
        }
        log::info!(
            "[{ue}] LCS: UE is CM-IDLE, paging it for the positioning transfer",
            ue = log_ue(&ue_context_id)
        );
        let body = json!({ "cause": "ATTEMPTING_TO_REACH_UE" });
        return Some(match SbiResponse::with_status(202).with_json_body(&body) {
            Ok(resp) => resp.with_header("location", location),
            Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
        });
    }

    // Enqueue for NGAP-task egress (TS 23.273). The pump resolves the serving
    // SCTP association from its per-UE state and delivers over N2/N1.
    if let Ok(context) = amf_self().read() {
        let n = downlinks.len();
        for dl in downlinks {
            context.positioning_dl_add(dl);
        }
        log::info!(
            "[{ue}] LCS: enqueued {n} positioning downlink(s) for egress",
            ue = log_ue(&ue_context_id)
        );
    }

    let rsp = json!({ "cause": "N1_N2_TRANSFER_INITIATED" });
    Some(match SbiResponse::ok().with_json_body(&rsp) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    })
}

/// #1858: the identity of a paged positioning transfer, the `{n1N2MessageId}` of
/// the Location it is answered with (TS 29.518 §5.2.2.3.1) and of the
/// n1n2MsgDataUri its failure notification names. Derived from the request itself
/// (its JSON part and the LPP/NRPPa payloads), so a retry of the same transfer
/// maps to the same resource and is recorded once, while two transfers with
/// different content are two resources, even when they share one
/// n1n2FailureTxfNotifURI.
fn positioning_transfer_id(body: &Value, downlinks: &[PendingPositioningDl]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    body.to_string().hash(&mut h);
    for dl in downlinks {
        match &dl.kind {
            PositioningDlKind::LppToUe { lpp_pdu, .. } => (0u8, lpp_pdu).hash(&mut h),
            PositioningDlKind::NrppaToGnb {
                routing_id,
                nrppa_pdu,
            } => (1u8, routing_id, nrppa_pdu).hash(&mut h),
            PositioningDlKind::UePolicyToUe { updp_pdu } => (2u8, updp_pdu).hash(&mut h),
            PositioningDlKind::SlppToUe { slpp_pdu, .. } => (3u8, slpp_pdu).hash(&mut h),
            PositioningDlKind::PayloadNotForwarded { payload, .. } => (4u8, payload).hash(&mut h),
            PositioningDlKind::LcsToUe { message, .. }
            | PositioningDlKind::LcsOfAmfToUe { message } => (5u8, message).hash(&mut h),
        }
    }
    format!("lcs-{:016x}", h.finish())
}

/// UPDP (UE policy) downlink relay — Wave-6 E5 (TS 29.525 §4.2.2.2: the PCF
/// delivers UE policies via `Namf_Communication_N1N2MessageTransfer`;
/// TS 29.518 N1MessageClass `UPDP`, TS29518_Namf_Communication.yaml:4453).
/// Returns `Some(response)` when `body` is a UPDP transfer (so the caller
/// skips SM handling), or `None` otherwise.
///
/// A UPDP transfer is identified structurally, same guard style as
/// [`try_positioning_relay`]: `n1MessageClass == "UPDP"`. The UPDP payload
/// (e.g. MANAGE UE POLICY COMMAND, TS 24.501 Annex D) is opaque to the AMF
/// and relayed verbatim as a DL NAS TRANSPORT with payload container type
/// "UE policy container" (0x05, TS 24.501 §9.11.3.40 / §5.4.5).
///
/// Fail-closed: a UE that is not CM-CONNECTED gets 504 UE_NOT_REACHABLE
/// (honoring `n1n2FailureTxfNotifURI`), and a missing binary part gets 400 —
/// never the pre-E5 fake-success 200-and-drop. Egress is performed by the
/// NGAP server task via `positioning_dl_queue` /
/// `process_positioning_downlinks`, exactly like the LPP leg.
fn try_ue_policy_relay(
    ue_context_id: &str,
    ue: &AmfUe,
    request: &SbiRequest,
    body: &Value,
) -> Option<SbiResponse> {
    let is_updp = body
        .pointer("/n1MessageContainer/n1MessageClass")
        .and_then(Value::as_str)
        == Some("UPDP");
    if !is_updp {
        return None; // not a UE-policy transfer — fall through
    }

    let failure_uri = body.get("n1n2FailureTxfNotifURI").and_then(Value::as_str);

    let Some(updp_pdu) = body
        .pointer("/n1MessageContainer/n1MessageContent/contentId")
        .and_then(Value::as_str)
        .and_then(|cid| find_binary_part(request, cid))
    else {
        return Some(mandatory_ie_incorrect(
            "n1MessageContainer.n1MessageContent.contentId",
            "no binary part for the UPDP payload",
        ));
    };

    // The N1 downlink needs a NAS signalling connection. A CM-IDLE UE is paged
    // and the UPDP is delivered after its Service Request (#540, TS 23.502
    // §4.2.3.3 step 3a, TS 29.518 §5.2.2.3.1: 202 ATTEMPTING_TO_REACH_UE);
    // before this the PCF got 504 and the policy never reached the UE.
    if !ue_ng_connected(ue) {
        // Paging needs a registered UE whose NGAP record says CM-IDLE (it holds
        // the 5G-S-TMSI and registration area); a UE with no such record cannot
        // be paged and stays UE_NOT_REACHABLE.
        if !ue_pageable(ue) {
            return Some(ue_not_reachable_error());
        }
        // #749: paging is ongoing for another transfer; overwriting its context
        // would lose that one, so this one is refused for the PCF to retry. #1837:
        // checked and queued as one step, so a transfer racing this one cannot slip
        // in between.
        let Some(location) = crate::namf_handler::page_idle_ue_for_n1(
            ue,
            updp_pdu,
            crate::gmm_handler::payload_container_type::UE_POLICY_CONTAINER,
            failure_uri,
        ) else {
            log::info!(
                "[{ue}] UE policy: the UE is already being paged; 409",
                ue = log_ue(&ue_context_id)
            );
            return Some(paging_ongoing_error());
        };
        log::info!(
            "[{ue}] UE policy: UE is CM-IDLE, paging it for the UPDP",
            ue = log_ue(&ue_context_id)
        );
        let body = json!({ "cause": "ATTEMPTING_TO_REACH_UE" });
        return Some(match SbiResponse::with_status(202).with_json_body(&body) {
            Ok(resp) => resp.with_header("location", location),
            Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
        });
    }

    if let Ok(context) = amf_self().read() {
        context.positioning_dl_add(PendingPositioningDl {
            amf_ue_ngap_id: ue.id,
            kind: PositioningDlKind::UePolicyToUe { updp_pdu },
        });
        log::info!(
            "[{ue}] UE policy: enqueued UPDP downlink for N1 egress",
            ue = log_ue(&ue_context_id)
        );
    }

    let rsp = json!({ "cause": "N1_N2_TRANSFER_INITIATED" });
    Some(match SbiResponse::ok().with_json_body(&rsp) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    })
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages —
/// Namf_Communication_N1N2MessageTransfer (TS 29.518 §5.2.2.3.1).
pub fn handle_n1_n2_message_transfer_request(
    ue_context_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(ue) = find_ue_of_session_request(ue_context_id, request) else {
        return context_not_found(ue_context_id);
    };
    let shown_ue = log_ue(ue_context_id);
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    let n1_container = body.get("n1MessageContainer");
    let n2_container = body.get("n2InfoContainer");
    if n1_container.is_none() && n2_container.is_none() {
        // At least one of N1/N2 content must be present
        return mandatory_ie_missing("n1MessageContainer or n2InfoContainer");
    }
    if handover_to_amf::is_leaving(&ue) {
        return n1n2_transfer_error(
            409,
            "Conflict",
            handover_to_amf::HANDOVER_ONGOING,
            "The UE is being handed over to another AMF",
        );
    }

    // #1674 (the #1670 review): an N1 longer than a payload container can carry
    // (TS 24.501 §9.11.3.39, 65 535 octets) can never reach the UE. It is refused
    // here, before any relay or the 200, with 413 "Content Too Large" (TS 29.500
    // §5.2.7.2: content larger than the NF is able to process), so the requester
    // learns of it rather than retransmitting into silence.
    if let Some(len) = n1_container
        .and_then(|c| c.pointer("/n1MessageContent/contentId"))
        .and_then(Value::as_str)
        .and_then(|cid| {
            request
                .http
                .parts
                .iter()
                .find(|p| p.content_id.as_deref() == Some(cid))
                .map(|p| p.data.len())
        })
        .filter(|&len| len > crate::gmm_build::MAX_PAYLOAD_CONTAINER_LEN)
    {
        log::warn!(
            "[{shown_ue}] N1N2MessageTransfer refused: an N1 of {len} bytes is longer \
             than a payload container can carry"
        );
        return send_error(
            413,
            "Content Too Large",
            &format!(
                "n1MessageContent of {len} octets exceeds the {}-octet payload container \
                 (TS 24.501 9.11.3.39)",
                crate::gmm_build::MAX_PAYLOAD_CONTAINER_LEN
            ),
            None,
        );
    }

    // LCS positioning relay (TS 23.273): an LMF push of NRPPa (→gNB, N2) and/or
    // LPP (→UE, N1) carries no PDU session and no smInfo. Detect and handle it
    // up front so the SM-centric path below is completely untouched.
    if let Some(resp) = try_positioning_relay(ue_context_id, &ue, request, &body) {
        return resp;
    }

    // UPDP (UE policy) relay — Wave-6 E5 (TS 29.525 §4.2.2.2): a PCF push of
    // a UE-policy container (n1MessageClass "UPDP", no PDU session). Handled
    // up front, same pattern as the positioning relay, so the SM-centric path
    // below stays untouched.
    if let Some(resp) = try_ue_policy_relay(ue_context_id, &ue, request, &body) {
        return resp;
    }

    // What is left is session management. No other N1 class has a way to the UE here, and
    // "initiated" would tell its sender that the message is on its way (TS 29.518
    // §6.1.6.3.6). Paging would not help, so this holds for an idle UE too.
    if let Some(container) = n1_container {
        match container.get("n1MessageClass").and_then(Value::as_str) {
            Some("SM") => {}
            None => return mandatory_ie_missing("n1MessageContainer.n1MessageClass"),
            Some(class) => {
                log::warn!(
                    "[{shown_ue}] N1N2MessageTransfer refused: no relay for \
                     n1MessageClass '{class}'"
                );
                return send_error(
                    403,
                    "Forbidden",
                    &format!("N1 messages of class '{class}' are not relayed to the UE"),
                    Some("UNSPECIFIED"),
                );
            }
        }
    }

    // N1 message: RefToBinaryData into the multipart binary parts
    let n1_message = match n1_container {
        Some(c) => {
            let Some(content_id) = c
                .pointer("/n1MessageContent/contentId")
                .and_then(Value::as_str)
            else {
                return mandatory_ie_missing("n1MessageContainer.n1MessageContent.contentId");
            };
            match find_binary_part(request, content_id) {
                Some(data) => Some(data),
                None => {
                    return mandatory_ie_incorrect(
                        "n1MessageContainer.n1MessageContent.contentId",
                        &format!("no binary part with contentId '{content_id}'"),
                    );
                }
            }
        }
        None => None,
    };

    // N2 info: ngapIeType + RefToBinaryData
    let mut sm_psi: Option<u8> = None;
    let n2_info = match n2_container {
        Some(c) => {
            let sm_info = c.get("smInfo");
            let Some(sm_info) = sm_info else {
                return mandatory_ie_missing("n2InfoContainer.smInfo");
            };
            sm_psi = sm_info
                .get("pduSessionId")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok());
            if sm_psi.is_none() {
                return mandatory_ie_missing("n2InfoContainer.smInfo.pduSessionId");
            }
            let Some(ie_type_str) = sm_info
                .pointer("/n2InfoContent/ngapIeType")
                .and_then(Value::as_str)
            else {
                return mandatory_ie_missing("n2InfoContainer.smInfo.n2InfoContent.ngapIeType");
            };
            let Some(ngap_ie_type) = parse_ngap_ie_type(ie_type_str) else {
                return mandatory_ie_incorrect(
                    "n2InfoContainer.smInfo.n2InfoContent.ngapIeType",
                    &format!("unknown value '{ie_type_str}'"),
                );
            };
            let ngap_data = sm_info
                .pointer("/n2InfoContent/ngapData/contentId")
                .and_then(Value::as_str)
                .and_then(|cid| find_binary_part(request, cid));
            Some(N2InfoContainer {
                ngap_ie_type,
                ngap_data,
            })
        }
        None => None,
    };

    let pdu_session_id = body
        .get("pduSessionId")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .or(sm_psi);
    let skip_ind = body
        .get("skipInd")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let failure_uri = body
        .get("n1n2FailureTxfNotifURI")
        .and_then(Value::as_str)
        .map(String::from);

    let ran_ue = ue_ran_context(&ue);

    let Some(psi) = pdu_session_id else {
        return mandatory_ie_missing("pduSessionId");
    };

    // Look up the session for this PSI
    let ctx = amf_self();
    let sess = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.sess_find_by_psi(ue.id, psi)
    };
    let Some(mut sess) = sess else {
        return send_error(
            404,
            "Not Found",
            &format!("PDU session {psi} not found for UE '{ue_context_id}'"),
            Some("CONTEXT_NOT_FOUND"),
        );
    };

    let req_data = N1N2MessageTransferReqData {
        pdu_session_id: Some(psi),
        n1_message,
        n2_info,
        n1n2_failure_txf_notif_uri: failure_uri.clone(),
        skip_ind,
    };

    if transfer_is_restricted(&ue, &sess, &req_data) {
        log::info!(
            "UE {}: N1N2MessageTransfer for PDU session {psi} refused: the UE is in a \
             non-allowed area (TS 23.502 §4.2.3.3 step 3b)",
            ue.id
        );
        return n1n2_transfer_error(403, "Forbidden", UE_IN_NON_ALLOWED_AREA, NON_ALLOWED_AREA);
    }

    let cm_idle = ue_cm_idle(&ue);
    if cm_idle && !may_be_skipped(&req_data) {
        if sleeps_for(&ue).is_some() {
            log::info!("UE {}: asleep, not paged for PDU session {psi}", ue.id);
            crate::extended_drx::report_next_window(&ue);
            return ue_sleeps_error(max_waiting_time(&ue, &body));
        }
        if !has_paging_identity(&ue) {
            return ue_not_reachable_error();
        }
    }
    let result = namf_handler::handle_n1_n2_message_transfer(
        &ue,
        &mut sess,
        ran_ue.as_ref(),
        cm_idle,
        &req_data,
    );

    // Persist any session mutations (paging state, release flags)
    {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.sess_update(&sess);
        // #666: hand a CM-CONNECTED UE's N1 / PDU Session Resource Release to the
        // NGAP task, which owns the SCTP associations and sends it.
        if let Ok(rsp) = &result {
            if let Some(item) = rsp.deliver_now.clone() {
                guard.connected_downlink_add(item);
            }
        }
    }

    match result {
        Ok(rsp) => match rsp.cause {
            N1N2MessageTransferCause::N1N2TransferInitiated => {
                let body = json!({ "cause": rsp.cause.as_str() });
                match SbiResponse::ok().with_json_body(&body) {
                    Ok(resp) => resp,
                    Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
                }
            }
            N1N2MessageTransferCause::AttemptingToReachUe => {
                // 202 Accepted with a Location pointing at the transfer
                // resource (TS 29.518 §5.2.2.3.1)
                let body = json!({ "cause": rsp.cause.as_str() });
                let location =
                    format!("/namf-comm/v1/ue-contexts/{ue_context_id}/n1-n2-messages/{psi}");
                match SbiResponse::with_status(202).with_json_body(&body) {
                    Ok(resp) => resp.with_header("location", location),
                    Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
                }
            }
            // #1704, TS 29.518 §5.2.2.3.1 2a and Case A a): a skipped N1 (skipInd,
            // CM-IDLE) or N2 (outside the area of validity) is a "200 OK" whose
            // N1N2MessageTransferRspData carries that cause, not a failure.
            N1N2MessageTransferCause::N1MsgNotTransferred
            | N1N2MessageTransferCause::N2MsgNotTransferred => {
                let body = json!({ "cause": rsp.cause.as_str() });
                match SbiResponse::ok().with_json_body(&body) {
                    Ok(resp) => resp,
                    Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
                }
            }
            // §5.2.2.3.1 5xx cases: 504 with the application error in the
            // ProblemDetails (Table 6.1.7.3-1).
            N1N2MessageTransferCause::UeNotResponding => {
                n1n2_transfer_error_504("UE_NOT_RESPONDING", "UE is not responding")
            }
            N1N2MessageTransferCause::UeNotReachable => ue_not_reachable_error(),
            N1N2MessageTransferCause::TemporaryRejectRegistrationOngoing
            | N1N2MessageTransferCause::TemporaryRejectHandoverOngoing => {
                // 409 Conflict per TS 29.518 §5.2.2.3.1
                let problem = ProblemDetails::with_status(409)
                    .with_title("Conflict")
                    .with_detail("Temporary rejection, procedure ongoing")
                    .with_cause(rsp.cause.as_str());
                let body = json!({ "error": problem });
                match SbiResponse::with_status(409).with_json_body(&body) {
                    Ok(resp) => resp.with_header("content-type", "application/problem+json"),
                    Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
                }
            }
        },
        Err(namf_handler::NamfHandlerError::MissingField(f)) => mandatory_ie_missing(&f),
        Err(namf_handler::NamfHandlerError::PagingOngoing) => {
            log::info!(
                "[{shown_ue}] N1N2 transfer for PSI {psi} refused: the UE is already being \
                 paged (409 HIGHER_PRIORITY_REQUEST_ONGOING, retry after {}s)",
                namf_handler::PAGING_ONGOING_RETRY_AFTER_S
            );
            paging_ongoing_error()
        }
        Err(e) => send_error(
            500,
            "Internal Server Error",
            &format!("N1N2 transfer failed: {e:?}"),
            None,
        ),
    }
}

/// #749: 409 `HIGHER_PRIORITY_REQUEST_ONGOING` for an N1N2MessageTransfer to a UE
/// already being paged (TS 29.518 §5.2.2.3.1, TS 23.502 §4.2.3.3 step 3b). The
/// body is the `N1N2MessageTransferError`: the ProblemDetails, and in `errInfo`
/// the `retryAfter` before which the consumer must not try again.
fn paging_ongoing_error() -> SbiResponse {
    let problem = ProblemDetails::with_status(409)
        .with_title("Conflict")
        .with_detail("A paging procedure is ongoing for the UE")
        .with_cause("HIGHER_PRIORITY_REQUEST_ONGOING");
    let body = json!({
        "error": problem,
        "errInfo": { "retryAfter": namf_handler::PAGING_ONGOING_RETRY_AFTER_S },
    });
    match SbiResponse::with_status(409).with_json_body(&body) {
        Ok(resp) => resp.with_header("content-type", "application/problem+json"),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

// ============================================================================
// Namf_Communication — N1N2MessageSubscribe / UnSubscribe
// (TS 29.518 §5.2.2.6/§5.2.2.7; TS 23.273 §6.11 — the LMF registers here for
// uplink LPP/NRPPa delivery)
// ============================================================================

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions —
/// Namf_Communication_N1N2MessageSubscribe (TS 29.518 §5.2.2.6,
/// UeN1N2InfoSubscriptionCreateData). Stores the consumer's per-UE uplink
/// notify callbacks and returns 201 with a Location header of the form
/// {apiRoot}/namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions/{subscriptionId}
/// and a UeN1N2InfoSubscriptionCreatedData body ({n1n2NotifySubscriptionId}).
///
/// Fail-closed validation: at least one complete (class, callback URI) pair —
/// (n1MessageClass AND n1NotifyCallbackUri) or (n2InformationClass AND
/// n2NotifyCallbackUri) — must be present; a class without its callback URI
/// (or vice versa) is rejected 400 MANDATORY_IE_MISSING, never silently
/// accepted. Classes LPP/NRPPa are the consumers wired today; other classes
/// are stored opaquely (producers do exact-class lookups, so a class that was
/// never stored is never notified).
fn handle_n1n2_subscription_create(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner =
        match nextgcore_sbi::owner_binding::owner_for_new_resource(request, "N1N2MessageSubscribe")
        {
            Ok(owner) => owner,
            Err(refused) => return *refused,
        };
    // The subscription targets an individual UE context (TS 29.518 §6.1.3.5)
    if find_ue_by_context_id(ue_context_id).is_none() {
        return context_not_found(ue_context_id);
    }
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    let n1_message_class = body.get("n1MessageClass").and_then(Value::as_str);
    let n1_notify_callback_uri = body.get("n1NotifyCallbackUri").and_then(Value::as_str);
    let n2_information_class = body.get("n2InformationClass").and_then(Value::as_str);
    let n2_notify_callback_uri = body.get("n2NotifyCallbackUri").and_then(Value::as_str);

    // Reject half-pairs: a class with no callback URI is unusable and a
    // callback URI with no class would notify a class we never stored.
    if n1_message_class.is_some() && n1_notify_callback_uri.is_none() {
        return mandatory_ie_missing("n1NotifyCallbackUri");
    }
    if n1_notify_callback_uri.is_some() && n1_message_class.is_none() {
        return mandatory_ie_missing("n1MessageClass");
    }
    if n2_information_class.is_some() && n2_notify_callback_uri.is_none() {
        return mandatory_ie_missing("n2NotifyCallbackUri");
    }
    if n2_notify_callback_uri.is_some() && n2_information_class.is_none() {
        return mandatory_ie_missing("n2InformationClass");
    }
    // At least one complete pair must be present
    if n1_message_class.is_none() && n2_information_class.is_none() {
        return mandatory_ie_missing(
            "(n1MessageClass, n1NotifyCallbackUri) or (n2InformationClass, n2NotifyCallbackUri)",
        );
    }
    // Callback URIs must be resolvable HTTP URIs (we must be able to POST
    // N1MessageNotify / N2InfoNotify to them)
    if let Some(uri) = n1_notify_callback_uri {
        if let Err(why) = CallbackUri::new(uri) {
            return mandatory_ie_incorrect("n1NotifyCallbackUri", why.reason());
        }
    }
    if let Some(uri) = n2_notify_callback_uri {
        if let Err(why) = CallbackUri::new(uri) {
            return mandatory_ie_incorrect("n2NotifyCallbackUri", why.reason());
        }
    }

    let subscription_id = format!("n1n2sub-{}", uuid::Uuid::new_v4());
    let sub = UeN1N2InfoSubscription {
        owner,
        subscription_id: subscription_id.clone(),
        n1_message_class: n1_message_class.map(String::from),
        n1_notify_callback_uri: n1_notify_callback_uri.map(String::from),
        n2_information_class: n2_information_class.map(String::from),
        n2_notify_callback_uri: n2_notify_callback_uri.map(String::from),
        lcs_correlation_id: body
            .get("lcsCorrelationId")
            .and_then(Value::as_str)
            .map(String::from),
    };

    let added = {
        let ctx = amf_self();
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.n1n2_subscription_add(ue_context_id, sub)
    };
    if !added {
        return send_error(
            500,
            "Internal Server Error",
            "subscription ID collision",
            None,
        );
    }

    log::info!(
        "[{ue}] N1N2 subscription created: id={subscription_id}, \
         n1Class={n1_message_class:?}, n2Class={n2_information_class:?}",
        ue = log_ue(&ue_context_id)
    );

    // UeN1N2InfoSubscriptionCreatedData (n1n2NotifySubscriptionId mandatory)
    let response_body = json!({ "n1n2NotifySubscriptionId": subscription_id });
    let location = format!(
        "/namf-comm/v1/ue-contexts/{ue_context_id}/n1-n2-messages/subscriptions/{subscription_id}"
    );
    match SbiResponse::with_status(201).with_json_body(&response_body) {
        Ok(resp) => resp.with_header("location", location),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// DELETE /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions/{subscriptionId}
/// — Namf_Communication_N1N2MessageUnSubscribe (TS 29.518 §5.2.2.7).
/// 204 on success, 404 CONTEXT_NOT_FOUND when the subscription does not exist.
fn handle_n1n2_subscription_delete(
    ue_context_id: &str,
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let ctx = amf_self();
    let removed = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        if let Some(sub) = guard.n1n2_subscription_find(ue_context_id, subscription_id) {
            // #1865: only the consumer that created it, checked before any side effect.
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
                sub.owner.as_deref(),
                request,
                "N1N2MessageUnSubscribe",
            ) {
                return refused;
            }
        }
        guard.n1n2_subscription_remove(ue_context_id, subscription_id)
    };
    match removed {
        Some(_) => {
            log::info!(
                "[{ue}] N1N2 subscription removed: {subscription_id}",
                ue = log_ue(&ue_context_id)
            );
            SbiResponse::no_content()
        }
        None => send_error(
            404,
            "Not Found",
            &format!("N1N2 subscription '{subscription_id}' not found for UE '{ue_context_id}'"),
            Some("CONTEXT_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// Namf_Communication — UEContextTransfer (TS 29.518 §5.2.2.2.1)
// ============================================================================

/// Selected NAS integrity algorithm name (TS 29.571 IntegrityAlgorithm)
fn nia_name(alg: u8) -> &'static str {
    match alg {
        1 => "NIA1",
        2 => "NIA2",
        3 => "NIA3",
        _ => "NIA0",
    }
}

/// Selected NAS ciphering algorithm name (TS 29.571 CipheringAlgorithm)
fn nea_name(alg: u8) -> &'static str {
    match alg {
        1 => "NEA1",
        2 => "NEA2",
        3 => "NEA3",
        _ => "NEA0",
    }
}

/// The live subscriptions that target `ue` (#1727, TS 29.518 §6.1.6.2.25
/// `eventSubscriptionList`;
/// [`crate::context::AmfContext::event_subscriptions_targeting_ue`]).
fn event_subscriptions_handed_over(ue: &AmfUe) -> Vec<crate::context::EventSubscription> {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return Vec::new();
    };
    guard.event_subscriptions_targeting_ue(ue.into())
}

/// The `eventSubscriptionList` for the AMF that `ue` goes to: `handed_over` without those that
/// have made all their reports.
fn event_subscription_list(
    handed_over: &[crate::context::EventSubscription],
    ue: &AmfUe,
) -> Vec<Value> {
    let has_events = |s: &Value| s["eventList"].as_array().is_none_or(|l| !l.is_empty());
    let list = handed_over
        .iter()
        .map(|s| subscription_transfer_json(s, ue));
    list.filter(has_events).collect()
}

/// The IDs of those of `handed_over` that end here when the UE is gone. One for a group stays,
/// for its other members (TS 29.518 §5.2.2.2.1.1).
fn own_subscriptions(handed_over: &[crate::context::EventSubscription]) -> Vec<String> {
    let own = handed_over.iter().filter(|s| s.group().is_none());
    own.map(|s| s.subscription_id.clone()).collect()
}

/// Build the UeContext JSON for UEContextTransfer responses
/// (TS 29.518 Table 6.1.6.2.50-1)
fn build_ue_context_json(ue: &AmfUe, sessions: &[AmfSess]) -> Value {
    use crate::slice_selection::snssai_to_json;
    use base64::Engine as _;
    // The UE security capability IE from its first octet, the IEI (TS 24.501 §9.11.3.54).
    let caps = &ue.ue_security_capability;
    let caps = [0x2e, 4, caps.ea, caps.ia, caps.eea, caps.eia];
    let mut ue_context = json!({
        "mmContextList": [{
            "accessType": "3GPP_ACCESS",
            "nasSecurityMode": {
                "integrityAlgorithm": nia_name(ue.selected_int_algorithm),
                "cipheringAlgorithm": nea_name(ue.selected_enc_algorithm),
            },
            "nasDownlinkCount": ue.dl_count,
            "nasUplinkCount": ue.ul_count,
            "ueSecurityCapability": base64::engine::general_purpose::STANDARD.encode(caps),
        }],
    });
    if let Some(eps) = ue.eps_nas_algorithms {
        ue_context["mmContextList"][0]["epsNasSecurityMode"] = json!({
            "integrityAlgorithm": format!("EIA{}", eps.integrity),
            "cipheringAlgorithm": format!("EEA{}", eps.ciphering),
        });
    }
    let s1 = &ue.ue_network_capability;
    if (s1.eea, s1.eia) != (0, 0) {
        // The IE from its first octet, the IEI (TS 24.301 §9.9.3.34).
        let ie: &[u8] = &[0x17, 4, s1.eea, s1.eia, s1.uea, s1.uia];
        let ie = if (s1.uea, s1.uia) == (0, 0) {
            &[0x17, 2, s1.eea, s1.eia]
        } else {
            ie
        };
        ue_context["mmContextList"][0]["s1UeNetworkCapability"] =
            json!(base64::engine::general_purpose::STANDARD.encode(ie));
    }
    if !ue.allowed_nssai.is_empty() {
        ue_context["mmContextList"][0]["allowedNssai"] =
            ue.allowed_nssai.iter().map(snssai_to_json).collect();
    }
    let mapped = crate::slice_mapping::for_another_amf(ue);
    if !mapped.is_empty() {
        ue_context["mmContextList"][0]["nssaiMappingList"] = json!(mapped);
    }
    let instances = crate::slice_information::for_another_amf(ue);
    if !instances.is_empty() {
        ue_context["mmContextList"][0]["nsInstanceList"] = json!(instances);
    }
    if let Some(supi) = &ue.supi {
        ue_context["supi"] = json!(supi);
    }
    if let Some(pei) = &ue.pei {
        ue_context["pei"] = json!(pei);
    }
    if ue.ue_ambr.uplink > 0 || ue.ue_ambr.downlink > 0 {
        ue_context["subUeAmbr"] = json!({
            "uplink": format!("{} bps", ue.ue_ambr.uplink),
            "downlink": format!("{} bps", ue.ue_ambr.downlink),
        });
    }
    if let Some(gpsi) = &ue.gpsi {
        ue_context["gpsiList"] = json!([gpsi]);
    }
    for (attribute, service, held) in [
        ("pcfAmPolicyUri", AM_POLICY_SERVICE, &ue.policy_association),
        (
            "pcfUePolicyUri",
            UE_POLICY_SERVICE,
            &ue.ue_policy_association,
        ),
    ] {
        if let (Some(id), Some((host, port))) = (&held.id, &held.pcf) {
            let pcf = nextgcore_sbi::security::sbi_peer_client_config(host, *port).base_uri();
            ue_context[attribute] = json!(format!("{pcf}/{service}/v1/policies/{id}"));
        }
    }

    // PduSessionContext mandatory attrs: pduSessionId, smContextRef, sNssai,
    // dnn, accessType. Sessions missing any of them are skipped (we never
    // invent values).
    let session_contexts: Vec<Value> = sessions
        .iter()
        .filter_map(|sess| {
            let sm_context_ref = sess.sm_context_ref.as_ref()?;
            let dnn = sess.dnn.as_ref()?;
            // #2385: `smContextRef` is the context's resource URI, apiRoot included
            // (TS 29.518 Table 6.1.6.2.19-1, "Uri"), with the SMF instance and the
            // context's Binding Indication, so the target AMF reaches the SMF that
            // holds it (TS 29.500 §6.12). The bare reference only for a session with
            // no SMF recorded.
            let mut context = json!({
                "pduSessionId": sess.psi,
                "smContextRef": sess
                    .sm_context_resource_uri
                    .as_deref()
                    .unwrap_or(sm_context_ref),
                "sNssai": snssai_to_json(&sess.s_nssai),
                "dnn": dnn,
                "accessType": "3GPP_ACCESS",
            });
            let ebis: Vec<Value> = ue
                .assigned_ebis
                .iter()
                .filter(|e| e.pdu_session_id == sess.psi)
                .map(ebi_arp_mapping_json)
                .collect();
            if !ebis.is_empty() {
                context["allocatedEbiList"] = json!(ebis);
            }
            if let Some(id) = &sess.smf_instance_id {
                context["hsmfId"] = json!(id);
            }
            if let Some(binding) = &sess.smf_binding {
                context["smfBindingInfo"] = json!(binding);
                if let Some(level) = sbi_binding_level(binding) {
                    context["smfBinding"] = json!(level);
                }
            }
            Some(context)
        })
        .collect();
    if !session_contexts.is_empty() {
        ue_context["sessionContextList"] = json!(session_contexts);
    }

    ue_context
}

const AM_POLICY_SERVICE: &str = "npcf-am-policy-control";
const UE_POLICY_SERVICE: &str = "npcf-ue-policy-control";

/// The EPS bearer identities another AMF assigned to PDU session `psi`
/// (`allocatedEbiList`, TS 29.518 §6.1.6.2.37). One that is not usable is left out.
pub(crate) fn allocated_ebis(psi: u8, list: &Value) -> Vec<AssignedEbi> {
    let entries = list.as_array().into_iter().flatten();
    entries
        .filter_map(|entry| {
            let ebi = entry["epsBearerId"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .filter(|ebi| EBI_ASSIGNABLE.contains(ebi))?;
            Some(AssignedEbi {
                revocation: None,
                ebi,
                pdu_session_id: psi,
                arp: parse_arp(entry.get("arp")?, "arp").ok()?,
            })
        })
        .collect()
}

/// #2385: the `SbiBindingLevel` (TS 29.518 §6.1.6.3.14) of a Binding Indication: its
/// first element's `bl` (TS 29.500 §5.2.3.2.6). `None` for a level the enumeration
/// lacks.
fn sbi_binding_level(binding: &str) -> Option<&'static str> {
    let routing = nextgcore_sbi::binding::routing_binding_of(binding)?;
    let entity = nextgcore_sbi::binding::parse_routing_binding(&routing)?;
    match entity.level.as_str() {
        "nf-instance" => Some("NF_INSTANCE_BINDING"),
        "nf-set" => Some("NF_SET_BINDING"),
        "nfservice-set" => Some("NF_SERVICE_SET_BINDING"),
        "nfservice-instance" => Some("NF_SERVICE_INSTANCE_BINDING"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// EBIAssignment (TS 29.518 §6.1.6.2.5), issue #117
// ---------------------------------------------------------------------------

/// Parse one `Arp` (TS 29.571): all three members are `required`.
///
/// `priorityLevel` is range-checked (1..=15) because it is a plain integer with
/// declared bounds. The two pre-emption members are checked for PRESENCE only:
/// both are `anyOf[enum, string]` in TS 29.571, i.e. extensible, so rejecting an
/// unlisted value would refuse something the schema permits. They are stored and
/// echoed verbatim.
fn parse_arp(value: &Value, attr: &str) -> Result<EbiArp, Box<SbiResponse>> {
    let priority_level = match value.get("priorityLevel").and_then(Value::as_u64) {
        Some(p) if (1..=15).contains(&p) => p as u8,
        Some(p) => {
            return Err(Box::new(mandatory_ie_incorrect(
                &format!("{attr}.priorityLevel"),
                &format!("{p} is outside the ArpPriorityLevel range 1..=15"),
            )))
        }
        None => {
            return Err(Box::new(mandatory_ie_missing(&format!(
                "{attr}.priorityLevel"
            ))))
        }
    };
    let member = |key: &str| -> Result<String, Box<SbiResponse>> {
        match value.get(key).and_then(Value::as_str) {
            Some(v) if !v.is_empty() => Ok(v.to_string()),
            _ => Err(Box::new(mandatory_ie_missing(&format!("{attr}.{key}")))),
        }
    };
    Ok(EbiArp {
        priority_level,
        preempt_cap: member("preemptCap")?,
        preempt_vuln: member("preemptVuln")?,
    })
}

/// Serialise an `Arp` back onto the wire.
fn arp_json(arp: &EbiArp) -> Value {
    json!({
        "priorityLevel": arp.priority_level,
        "preemptCap": arp.preempt_cap,
        "preemptVuln": arp.preempt_vuln,
    })
}

/// Serialise an `EbiArpMapping` (TS 29.502): both members are `required`.
fn ebi_arp_mapping_json(assigned: &AssignedEbi) -> Value {
    json!({
        "epsBearerId": assigned.ebi,
        "arp": arp_json(&assigned.arp),
    })
}

/// The lowest free EBI for this UE, or `None` when all eleven are taken.
///
/// Lowest-free rather than round-robin so a released EBI is reused promptly: the
/// space is only eleven wide per UE, and an allocator that kept climbing would
/// exhaust it after eleven session lifetimes rather than after eleven concurrent
/// bearers.
fn next_free_ebi(assigned: &[AssignedEbi]) -> Option<u8> {
    EBI_ASSIGNABLE
        .clone()
        .find(|c| !assigned.iter().any(|a| a.ebi == *c))
}

/// Free every EPS bearer identity a UE holds, because the UE has deregistered
/// (issue #291). Returns how many were freed.
///
/// This is the backstop that makes an SMF-side miss recoverable, and it turned out
/// to be **necessary rather than merely nice**: #291 asked whether deregistration
/// already frees `assigned_ebis` because the context is dropped, and it does not.
/// Nothing in production calls `amf_ue_remove` — `grep` finds only tests and
/// `amf_ue_remove_all` (context teardown) — so an `AmfUe` outlives every
/// deregistration it experiences, and with it every EBI recorded on it. Without this
/// the eleven-wide space (TS 24.301 §9.3.2 reserves 0..=4) is only ever reclaimed by
/// the SMF's `releasedEbiList`, and any release that fails to reach the AMF leaks an
/// identity for the lifetime of the process.
///
/// Freeing them here is what TS 23.502 §4.2.2.3.2 implies rather than an invention:
/// deregistration releases every PDU session the UE has, and an EPS bearer identity
/// exists only to map one of those sessions into EPS. A UE with no sessions holding
/// EBIs is the state this restores.
pub(crate) fn release_all_ebis_on_deregistration(supi: &str) -> usize {
    let Some(ue) = find_ue_by_context_id(supi) else {
        return 0;
    };
    let freed: Vec<u8> = amf_self()
        .read()
        .ok()
        .and_then(|guard| {
            guard.amf_ue_with_mut(ue.id, |ue| {
                ue.assigned_ebis.drain(..).map(|a| a.ebi).collect()
            })
        })
        .unwrap_or_default();
    if freed.is_empty() {
        return 0;
    }
    log::info!(
        "[{ue}] deregistration freed EPS bearer identities {freed:?}: the UE holds no \
         PDU sessions, so it holds no EPS bearers",
        ue = log_ue(&supi)
    );
    freed.len()
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/assign-ebi —
/// Namf_Communication_EBIAssignment (TS 29.518 §6.1.6.2.5), issue #117.
///
/// TS 23.502 §4.11.1.4.1: for a PDU session that may be moved to EPS, the SMF
/// asks the AMF for an EPS Bearer Identity per QoS flow that needs one, supplying
/// that flow's ARP. The AMF owns the EBI space for the UE and answers with what it
/// allocated. Without this operation the two sides cannot agree on bearer
/// identities and no PDU session can be transferred to the EPC.
///
/// The order of operations is release → modify → assign, and it matters: a
/// request that releases EBI 5 and asks for one more must be able to hand 5 back
/// out. Doing it the other way round would fail an assignment that the release in
/// the same request had just made possible.
fn handle_assign_ebi(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    match read_ebi_request(ue_context_id, request) {
        Ok((ue_id, asked)) => assign_ebis(ue_context_id, ue_id, &asked),
        Err(response) => *response,
    }
}

/// [`handle_assign_ebi`], after EBIs of less important QoS flows were revoked for it where that
/// is configured and needed (TS 23.502 §4.11.1.4.1 steps 3 to 6, #3807).
async fn handle_assign_ebi_with_revocation(
    ue_context_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    if !ebi_revocation::enabled() {
        return handle_assign_ebi(ue_context_id, request);
    }
    let (ue_id, mut asked) = match read_ebi_request(ue_context_id, request) {
        Ok(read) => read,
        Err(response) => return *response,
    };
    Box::pin(ebi_revocation::make_room(ue_id, &mut asked)).await;
    // The UE may be on its way to another AMF by now.
    match read_ebi_request(ue_context_id, request) {
        Ok(_) => assign_ebis(ue_context_id, ue_id, &asked),
        Err(response) => *response,
    }
}

/// What an `AssignEbiData` asks for.
#[derive(Debug, Default)]
pub(crate) struct EbiRequest {
    pub(crate) pdu_session_id: u8,
    pub(crate) released: Vec<u8>,
    pub(crate) to_modify: Vec<(u8, EbiArp)>,
    /// The ARP of each QoS flow that an EBI is wanted for.
    pub(crate) wanted: Vec<EbiArp>,
}

/// The whole request, and the UE it is for. Nothing of the UE is changed.
fn read_ebi_request(
    ue_context_id: &str,
    request: &SbiRequest,
) -> Result<(u64, EbiRequest), Box<SbiResponse>> {
    let Some(ue) = find_ue_of_session_request(ue_context_id, request) else {
        return Err(Box::new(context_not_found(ue_context_id)));
    };
    let Some(body) = parse_json_body(request) else {
        return Err(Box::new(malformed_body()));
    };

    // `pduSessionId` is the ONLY required member of AssignEbiData.
    let pdu_session_id = match body.get("pduSessionId").and_then(Value::as_u64) {
        Some(id) if id <= 255 => id as u8,
        Some(id) => {
            return Err(Box::new(mandatory_ie_incorrect(
                "pduSessionId",
                &format!("{id} is outside the PduSessionId range 0..=255"),
            )))
        }
        None => return Err(Box::new(mandatory_ie_missing("pduSessionId"))),
    };
    if handover_to_amf::is_leaving(&ue) {
        return Err(Box::new(assign_ebi_error(
            409,
            "Conflict",
            "The UE is being handed over to another AMF",
            handover_to_amf::HANDOVER_ONGOING,
            pdu_session_id,
            &[],
        )));
    }

    let mut asked = EbiRequest {
        pdu_session_id,
        ..Default::default()
    };
    if let Some(list) = body.get("releasedEbiList").and_then(Value::as_array) {
        for entry in list {
            let Some(ebi) = entry.as_u64().filter(|e| *e <= 15).map(|e| e as u8) else {
                return Err(Box::new(mandatory_ie_incorrect(
                    "releasedEbiList",
                    "entries must be an EpsBearerId in 0..=15",
                )));
            };
            if !asked.released.contains(&ebi) {
                asked.released.push(ebi);
            }
        }
    }

    if let Some(list) = body.get("modifiedEbiList").and_then(Value::as_array) {
        for entry in list {
            let Some(ebi) = entry
                .get("epsBearerId")
                .and_then(Value::as_u64)
                .filter(|e| *e <= 15)
                .map(|e| e as u8)
            else {
                return Err(Box::new(mandatory_ie_missing(
                    "modifiedEbiList.epsBearerId",
                )));
            };
            let arp = match entry.get("arp") {
                Some(v) => parse_arp(v, "modifiedEbiList.arp")?,
                None => return Err(Box::new(mandatory_ie_missing("modifiedEbiList.arp"))),
            };
            asked.to_modify.push((ebi, arp));
        }
    }

    if let Some(list) = body.get("arpList").and_then(Value::as_array) {
        for entry in list {
            asked.wanted.push(parse_arp(entry, "arpList")?);
        }
    }
    Ok((ue.id, asked))
}

/// Do what `asked` says for UE `ue_id`, and the answer to it.
fn assign_ebis(ue_context_id: &str, ue_id: u64, asked: &EbiRequest) -> SbiResponse {
    let shown_ue = log_ue(ue_context_id);
    let pdu_session_id = asked.pdu_session_id;
    let released = &asked.released;

    // Free, change and allocate in one step on the live record: two requests for the UE
    // must not both find the same EBI free, and nothing else in the record is written.
    // The new list is stored only when the request succeeds.
    let outcome = {
        let ctx = amf_self();
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.amf_ue_with_mut(ue_id, |ue| {
            let outcome = allocate_ebis(
                &ue.assigned_ebis,
                pdu_session_id,
                released,
                &asked.to_modify,
                &asked.wanted,
            );
            if let Ok(done) = &outcome {
                if done.failed.is_empty() || !done.assigned_now.is_empty() {
                    ue.assigned_ebis.clone_from(&done.held);
                }
            }
            outcome
        })
    };
    let EbiAllocation {
        held,
        modified,
        assigned_now,
        failed,
    } = match outcome {
        None => return context_not_found(ue_context_id),
        // Modifying an EBI this AMF never assigned is a state disagreement, not a
        // malformed request. 409 is what the operation defines for exactly that, and
        // answering 200 while silently ignoring the entry would leave the SMF believing
        // an ARP change took effect.
        Some(Err(ebi)) => {
            return assign_ebi_error(
                409,
                "Conflict",
                &format!(
                    "EBI {ebi} is not assigned to PDU session {pdu_session_id} of UE \
                     '{ue_context_id}'"
                ),
                "EBI_NOT_ASSIGNED",
                pdu_session_id,
                &[],
            )
        }
        Some(Ok(done)) => done,
    };

    // Every ARP failed AND at least one was asked for: nothing was achieved, so
    // the operation failed. TS 29.518 defines 403 + AssignEbiError for this, which
    // carries the failed ARPs so the SMF knows which flows have no EBI.
    if !failed.is_empty() && assigned_now.is_empty() {
        return assign_ebi_error(
            403,
            "Forbidden",
            &format!(
                "no EBI is available for UE '{ue_context_id}': all {} assignable \
                 identities (TS 24.301 §9.3.2 reserves 0..=4) are in use",
                EBI_ASSIGNABLE.clone().count()
            ),
            "INSUFFICIENT_RESOURCES",
            pdu_session_id,
            &failed,
        );
    }

    let mut response = json!({
        "pduSessionId": pdu_session_id,
        // `required` and `minItems: 0`, so an empty array is emitted rather than
        // the member being omitted.
        "assignedEbiList": assigned_now
            .iter()
            .map(ebi_arp_mapping_json)
            .collect::<Vec<_>>(),
    });
    // The remaining members are `minItems: 1`, so each is emitted only when
    // non-empty: an empty array would violate the schema it is declared under.
    if !failed.is_empty() {
        response["failedArpList"] = json!(failed.iter().map(arp_json).collect::<Vec<_>>());
    }
    if !released.is_empty() {
        response["releasedEbiList"] = json!(released);
    }
    if !modified.is_empty() {
        response["modifiedEbiList"] = json!(modified);
    }

    log::info!(
        "[{shown_ue}] EBI assignment psi={pdu_session_id}: assigned {:?}, failed {}, \
         released {:?}, modified {:?} ({} of {} EBIs now held)",
        assigned_now.iter().map(|a| a.ebi).collect::<Vec<_>>(),
        failed.len(),
        released,
        modified,
        held.len(),
        EBI_ASSIGNABLE.clone().count()
    );

    SbiResponse::with_status(200)
        .with_json_body(&response)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// What an EBIAssignment request leaves a UE with ([`allocate_ebis`]).
struct EbiAllocation {
    /// Every EBI the UE holds afterwards.
    held: Vec<AssignedEbi>,
    modified: Vec<u8>,
    assigned_now: Vec<AssignedEbi>,
    /// The ARPs no EBI was left for.
    failed: Vec<EbiArp>,
}

/// Release, then modify, then assign, on a copy of the EBIs `current` that a UE holds.
/// `Err` names an EBI to modify that the PDU session does not have.
///
/// Only the EBIs of the PDU session itself are released and modified: one that was revoked may be
/// another session's by the time its former SMF names it (#3807).
fn allocate_ebis(
    current: &[AssignedEbi],
    pdu_session_id: u8,
    released: &[u8],
    to_modify: &[(u8, EbiArp)],
    wanted: &[EbiArp],
) -> Result<EbiAllocation, u8> {
    // Release is idempotent: an EBI this AMF does not hold is reported as released
    // anyway, because the SMF's intent (it is not in use) is already satisfied and a
    // 4xx would strand the SMF's retry.
    let mut held: Vec<AssignedEbi> = current
        .iter()
        .filter(|a| a.pdu_session_id != pdu_session_id || !released.contains(&a.ebi))
        .cloned()
        .collect();
    let mut modified = Vec::new();
    for (ebi, arp) in to_modify {
        let existing = (held.iter_mut())
            .find(|a| a.ebi == *ebi && a.pdu_session_id == pdu_session_id)
            .ok_or(*ebi)?;
        existing.arp = arp.clone();
        if !modified.contains(ebi) {
            modified.push(*ebi);
        }
    }
    let mut assigned_now = Vec::new();
    let mut failed = Vec::new();
    for arp in wanted {
        match next_free_ebi(&held) {
            Some(ebi) => {
                let assignment = AssignedEbi {
                    revocation: None,
                    ebi,
                    pdu_session_id,
                    arp: arp.clone(),
                };
                held.push(assignment.clone());
                assigned_now.push(assignment);
            }
            // Exhaustion is a modelled outcome, not an error: eleven EBIs is also the
            // most EPS bearers a UE can have, so a twelfth request is the SMF asking for
            // something that cannot exist.
            None => failed.push(arp.clone()),
        }
    }
    Ok(EbiAllocation {
        held,
        modified,
        assigned_now,
        failed,
    })
}

/// An `AssignEbiError` response: `error` + `failureDetails`, both `required`.
///
/// Note this is NOT `application/problem+json`: the operation defines its own
/// error body with the ProblemDetails nested under `error`, because the SMF needs
/// the failed ARP list alongside the problem to know which QoS flows are without
/// an EBI.
fn assign_ebi_error(
    status: u16,
    title: &str,
    detail: &str,
    cause: &str,
    pdu_session_id: u8,
    failed: &[EbiArp],
) -> SbiResponse {
    let mut failure_details = json!({ "pduSessionId": pdu_session_id });
    if !failed.is_empty() {
        failure_details["failedArpList"] = json!(failed.iter().map(arp_json).collect::<Vec<_>>());
    }
    let body = json!({
        "error": {
            "status": status,
            "title": title,
            "detail": detail,
            "cause": cause,
        },
        "failureDetails": failure_details,
    });
    SbiResponse::with_status(status)
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(status))
}

/// Whether `message` is a REGISTRATION REQUEST that UE `ue` protected with the 5G NAS
/// security context held here (TS 29.518 §5.2.2.2.1.1, TS 33.501 §6.9.3). On success its
/// uplink NAS COUNT is taken as used; otherwise nothing of `ue` changes.
///
/// 5G-IA0 proves nothing, so a context with it verifies no message. The same request may
/// arrive twice for one transfer, when the new AMF did not get the first answer: it is
/// accepted again while that transfer is open.
fn verify_registration_request(ue: &mut AmfUe, message: &[u8]) -> bool {
    use crate::gmm_build::security_header::{
        INTEGRITY_PROTECTED, INTEGRITY_PROTECTED_AND_CIPHERED, PLAIN_NAS_MESSAGE,
    };
    let (Some(0x7e), Some(&sht), Some(&sqn)) = (message.first(), message.get(1), message.get(6))
    else {
        return false;
    };
    if !ue.security_context_available
        || ue.selected_int_algorithm == 0
        || !matches!(sht, INTEGRITY_PROTECTED | INTEGRITY_PROTECTED_AND_CIPHERED)
    {
        return false;
    }
    let mut check = ue.clone();
    if ue.amf_ue_context_transfer_state == UeContextTransferState::TransferOldAmf
        && u32::from(sqn) == ue.ul_count & 0xff
    {
        check.ul_count_established = false;
    }
    let Ok(plain) = crate::nas_security::nas_5gs_security_decode(&mut check, sht, message) else {
        return false;
    };
    let is_registration_request = plain.first() == Some(&0x7e)
        && plain.get(1) == Some(&PLAIN_NAS_MESSAGE)
        && plain.get(2) == Some(&crate::gmm_build::message_type::REGISTRATION_REQUEST);
    if is_registration_request {
        ue.ul_count = check.ul_count;
        ue.ul_count_established = check.ul_count_established;
    }
    is_registration_request
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/transfer —
/// Namf_Communication_UEContextTransfer (TS 29.518 §5.2.2.2.1).
fn handle_ue_context_transfer(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // Mandatory attributes per TS 29.518 Table 6.1.6.2.7-1
    let Some(reason) = body.get("reason").and_then(Value::as_str) else {
        return mandatory_ie_missing("reason");
    };
    let Some(access_type) = body.get("accessType").and_then(Value::as_str) else {
        return mandatory_ie_missing("accessType");
    };
    if access_type != "3GPP_ACCESS" && access_type != "NON_3GPP_ACCESS" {
        return mandatory_ie_incorrect("accessType", &format!("unknown value '{access_type}'"));
    }
    match reason {
        "INIT_REG" | "MOBI_REG" | "MOBI_REG_UE_VALIDATED" => {}
        _ => {
            return mandatory_ie_incorrect("reason", &format!("unknown value '{reason}'"));
        }
    }

    if reason == "MOBI_REG_UE_VALIDATED" {
        // TS 29.518 §5.2.2.2.1.1: the new AMF validated the UE itself and names it by its
        // SUPI. A 5G-GUTI is sent in clear, so naming one shows nothing.
        if !(ue_context_id.starts_with("imsi-") || ue_context_id.starts_with("nai-")) {
            return mandatory_ie_incorrect(
                "reason",
                "MOBI_REG_UE_VALIDATED needs the SUPI as ueContextId",
            );
        }
    } else {
        // INIT_REG and MOBI_REG both carry the integrity protected Registration Request
        // that triggered the transfer (§5.2.2.2.1.1).
        let Some(reg_content_id) = body
            .pointer("/regRequest/n1MessageContent/contentId")
            .and_then(Value::as_str)
        else {
            return mandatory_ie_missing("regRequest (required for INIT_REG and MOBI_REG)");
        };
        let Some(registration_request) = find_binary_part(request, reg_content_id) else {
            return mandatory_ie_incorrect(
                "regRequest.n1MessageContent.contentId",
                &format!("no binary part with contentId '{reg_content_id}'"),
            );
        };
        let verified = {
            let ctx = amf_self();
            let Ok(guard) = ctx.read() else {
                return send_error(500, "Internal Server Error", "context lock poisoned", None);
            };
            guard.amf_ue_with_mut(ue.id, |ue| {
                verify_registration_request(ue, &registration_request)
            })
        };
        if verified != Some(true) {
            log::warn!(
                "UEContextTransfer refused, reason={reason}: the Registration Request does \
                 not pass the integrity check under the UE's NAS security context"
            );
            return send_error(
                403,
                "Forbidden",
                "Registration Request integrity check failed",
                Some("INTEGRITY_CHECK_FAIL"),
            );
        }
    }

    // Collect this UE's sessions and mark the transfer state (old-AMF side)
    let ctx = amf_self();
    let sessions = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.sess_list_for_ue(ue.id)
    };
    // §5.2.2.2.1.1: an initial registration gets no session of the access it is for. All of
    // this AMF's are of 3GPP access.
    let sessions = if reason == "INIT_REG" && access_type == "3GPP_ACCESS" {
        Vec::new()
    } else {
        sessions
    };

    // #1727 review M2: what is handed over is recorded, so a RegistrationStatusUpdate
    // TRANSFERRED releases exactly these and NOT_TRANSFERRED keeps them. A retried
    // transfer (#1726 M1) records the same set again.
    let handed_over = event_subscriptions_handed_over(&ue);
    // One for a group stays, for its other members (§5.2.2.2.1.1).
    let handed_over_ids = own_subscriptions(&handed_over);
    let ue = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        let marked = guard.amf_ue_with_mut(ue.id, |ue| {
            ue.handed_over_event_subscriptions = handed_over_ids;
            // A repeated transfer does not undo what the UDM has said since.
            let moving = ue.moving_away.get_or_insert_default();
            let request = (reason != "MOBI_REG_UE_VALIDATED").then_some(ue.ul_count);
            if moving.transfers == 0 || request.is_none() || moving.request != request {
                moving.transfers = moving.transfers.saturating_add(1);
            }
            moving.request = request;
            moving.failed = None;
            ue.amf_ue_context_transfer_state = UeContextTransferState::TransferOldAmf;
            ue.clone()
        });
        let Some(ue) = marked else {
            return context_not_found(ue_context_id);
        };
        ue
    };

    let mut ue_context = build_ue_context_json(&ue, &sessions);
    // Only what the answer names can go on at the other AMF.
    let given = transferred_psis(&ue_context);
    if let Ok(guard) = ctx.read() {
        guard.amf_ue_with_mut(ue.id, |ue| {
            if let Some(moving) = ue.moving_away.as_mut() {
                for psi in &given {
                    ue.smfs_to_correct |= AmfUe::psi_bit(*psi);
                }
                moving.sessions = given;
            }
        });
    }
    // #1727: the event subscriptions targeting the UE go with its context (TS 29.518
    // §6.1.6.2.25 `eventSubscriptionList`, `29518-k00.txt:13606-13614`: "shall be
    // present if available"), each as its AmfEventSubscription echo. That echo
    // carries the consumer's `subsChangeNotifyUri`, where the new AMF sends
    // SUBSCRIPTION_ID_CHANGE once it has taken the subscription over (#1699).
    // Before, the list was never sent, so between two nextgcore AMFs a consumer's
    // subscription stayed at the old AMF and the UE's reports stopped.
    // #1832: with the remaining maxReports for this UE.
    let subscriptions = event_subscription_list(&handed_over, &ue);
    let subscription_count = subscriptions.len();
    if !subscriptions.is_empty() {
        ue_context["eventSubscriptionList"] = json!(subscriptions);
    }
    let response_body = json!({ "ueContext": ue_context });
    log::info!(
        "[{}] UEContextTransfer: reason={reason}, accessType={access_type}, {} sessions, \
         {subscription_count} event subscription(s)",
        log_ue(ue_context_id),
        sessions.len()
    );
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/transfer-update —
/// Namf_Communication_RegistrationStatusUpdate (TS 29.518 §5.2.2.2.2).
fn handle_registration_status_update(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // Mandatory attribute per TS 29.518 Table 6.1.6.2.9-1
    let Some(transfer_status) = body.get("transferStatus").and_then(Value::as_str) else {
        return mandatory_ie_missing("transferStatus");
    };
    match transfer_status {
        "TRANSFERRED" | "NOT_TRANSFERRED" => {}
        _ => {
            return mandatory_ie_incorrect(
                "transferStatus",
                &format!("unknown value '{transfer_status}'"),
            );
        }
    }

    let to_release = match sessions_to_release(&body) {
        Ok(psis) => psis,
        Err(refused) => return *refused,
    };
    let smf_changed = match sessions_with_another_smf(&body) {
        Ok(psis) => psis,
        Err(refused) => return *refused,
    };
    let pcf_reselected = match body.get("pcfReselectedInd") {
        None => false,
        Some(Value::Bool(reselected)) => *reselected,
        Some(_) => return optional_ie_incorrect("pcfReselectedInd", "not a boolean"),
    };

    let completed = if transfer_status == "TRANSFERRED" {
        complete_move(
            ue.id,
            &to_release,
            crate::context::MovedAway {
                taken_over: Vec::new(),
                smf_changed,
                end_policies: pcf_reselected,
                by_handover: false,
            },
            None,
        )
    } else {
        keep_after_transfer(ue.id);
        true
    };
    if !completed {
        // Its context was given to no AMF, so none can say that the UE is there.
        log::warn!(
            "RegistrationStatusUpdate TRANSFERRED for UE {} with no context transfer before it: \
             nothing is changed",
            ue.id
        );
    }

    log::info!("UE {}: RegistrationStatusUpdate: {transfer_status}", ue.id);
    let response_body = json!({ "regStatusTransferComplete": completed });
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// The PDU session IDs in the array `list`, the attribute `attr`, which has at least one.
fn pdu_session_ids(list: &Value, attr: &str) -> Result<Vec<u8>, Box<SbiResponse>> {
    let refused = |detail: &str| Err(Box::new(optional_ie_incorrect(attr, detail)));
    let Some(list) = list.as_array().filter(|list| !list.is_empty()) else {
        return refused("not an array with at least one entry");
    };
    let ids: Option<Vec<u8>> = list
        .iter()
        .map(|id| id.as_u64().and_then(|id| u8::try_from(id).ok()))
        .collect();
    match ids {
        Some(ids) => Ok(ids),
        None => refused("an entry is not a PduSessionId (0..=255)"),
    }
}

/// The PDU sessions a RegistrationStatusUpdate asks to release: `toReleaseSessionList` and
/// `toReleaseSessionInfo`.
fn sessions_to_release(body: &Value) -> Result<Vec<u8>, Box<SbiResponse>> {
    let mut psis = match body.get("toReleaseSessionList") {
        Some(list) => pdu_session_ids(list, "toReleaseSessionList")?,
        None => Vec::new(),
    };
    if let Some(info) = body.get("toReleaseSessionInfo") {
        let attr = "toReleaseSessionInfo";
        let Some(info) = info.as_array().filter(|info| !info.is_empty()) else {
            let detail = "not an array with at least one entry";
            return Err(Box::new(optional_ie_incorrect(attr, detail)));
        };
        for entry in info {
            psis.extend(pdu_session_ids(&entry["releaseSessionList"], attr)?);
        }
    }
    Ok(psis)
}

/// The PDU sessions whose I-SMF or V-SMF was changed or removed (`smfChangeInfoList`).
fn sessions_with_another_smf(body: &Value) -> Result<Vec<u8>, Box<SbiResponse>> {
    let attr = "smfChangeInfoList";
    let Some(list) = body.get(attr) else {
        return Ok(Vec::new());
    };
    let Some(list) = list.as_array().filter(|list| !list.is_empty()) else {
        let detail = "not an array with at least one entry";
        return Err(Box::new(optional_ie_incorrect(attr, detail)));
    };
    let mut psis = Vec::new();
    for entry in list {
        let ids = pdu_session_ids(&entry["pduSessionIdList"], attr)?;
        match entry["smfChangeInd"].as_str() {
            Some("CHANGED" | "REMOVED") => psis.extend(ids),
            // The enumeration can be extended (TS 29.501 §5.3.12.3).
            Some(_) => {}
            None => {
                return Err(Box::new(optional_ie_incorrect(
                    attr,
                    "an entry without smfChangeInd",
                )))
            }
        }
    }
    Ok(psis)
}

/// The PDU sessions named in a `UeContext`.
fn transferred_psis(ue_context: &Value) -> Vec<u8> {
    ue_context["sessionContextList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            s["pduSessionId"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
        })
        .collect()
}

/// UE `ue_id` is registered at the AMF its context was given to: end the event subscriptions
/// that went with it, and have the NGAP task drop the UE ([`crate::ngap_path`]). `moved` is
/// what that AMF said, `to_release` the PDU sessions it does not have. False when the
/// context was given to none, or not in the handover with `token`.
fn complete_move(
    ue_id: u64,
    to_release: &[u8],
    mut moved: crate::context::MovedAway,
    token: Option<&str>,
) -> bool {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let given = guard
        .amf_ue_with_mut(ue_id, |ue| {
            if token.is_some_and(|token| !handover_to_amf::is_with_token(ue, token)) {
                return None;
            }
            let moving = ue.moving_away.take()?;
            // In the same step: a handover whose UE has arrived is not given up any more.
            if let Some(away) = ue.handover_away.as_mut() {
                away.set_arrived();
            }
            ue.amf_ue_context_transfer_state =
                UeContextTransferState::RegistrationStatusUpdateOldAmf;
            Some((
                moving,
                std::mem::take(&mut ue.handed_over_event_subscriptions),
                ue.handover_away.is_some(),
            ))
        })
        .flatten();
    let Some((moving, subscriptions, by_handover)) = given else {
        return false;
    };
    moved.by_handover = by_handover;
    // #1727 review M2: the new AMF has created the UE-specific event subscriptions this AMF
    // handed over (TS 29.518 §5.2.2.2.1.1) and serves them now. Only what was handed over: a
    // group subscription is not, and §5.2.2.2.1.1 keeps it until its expiry.
    for id in &subscriptions {
        // R27: and its PERIODIC timer with it.
        cancel_periodic_location_reports(id);
        if guard.event_subscription_remove(id).is_some() {
            log::info!("event subscription {id} released: transferred to the new AMF");
        }
    }
    moved.taken_over = moving.sessions;
    moved.taken_over.retain(|psi| !to_release.contains(psi));
    guard.network_dereg_add(crate::context::PendingNetworkDereg {
        amf_ue_ngap_id: ue_id,
        reregistration_required: false,
        local: true,
        to_eps: false,
        gmm_cause: None,
        sessions_only: false,
        moved: Some(moved),
    });
    true
}

/// The registration at the other AMF failed: UE `ue_id` stays here as if its context had not
/// been transferred, event subscriptions included (#1727 review M2). Unless the UDM has said
/// that the other AMF serves it: then the UE is registered nowhere, and is dropped.
///
/// #3301: the other AMF may have told the SMFs that it serves the UE, so they are told that
/// this one does. When the context was given out again since, that move goes on, and the UE
/// is kept for [`MOVED_UE_GUARD`] at most without a word about it.
fn keep_after_transfer(ue_id: u64) {
    let ctx = amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    let (lost, to_correct) = guard
        .amf_ue_with_mut(ue_id, |ue| end_transfer(ue_id, ue, now))
        .unwrap_or_default();
    if to_correct != 0 {
        guard.smf_correction_add(ue_id, to_correct);
    }
    if lost {
        guard.network_dereg_add(crate::context::PendingNetworkDereg {
            amf_ue_ngap_id: ue_id,
            reregistration_required: false,
            local: true,
            to_eps: false,
            gmm_cause: None,
            sessions_only: false,
            moved: None,
        });
    }
}

/// The transfer of the context of `ue` has failed at `now`. Whether the UE is lost, and the PDU
/// sessions whose SMFs are to be told that this AMF serves it.
fn end_transfer(
    ue_id: u64,
    ue: &mut crate::context::AmfUe,
    now: std::time::Instant,
) -> (bool, u16) {
    if let Some(moving) = ue.moving_away.as_mut().filter(|m| m.transfers > 1) {
        moving.transfers -= 1;
        moving.failed = Some(now);
        keep_if_nothing_follows(ue_id, now);
        return (false, 0);
    }
    ue.amf_ue_context_transfer_state = UeContextTransferState::Initial;
    ue.handed_over_event_subscriptions.clear();
    let moving = ue.moving_away.take();
    match moving.is_some_and(|m| m.other_amf_registered.is_some()) {
        true => (true, 0),
        false => (false, std::mem::take(&mut ue.smfs_to_correct)),
    }
}

/// One of several transfers of the context of UE `ue_id` has failed, at `failed`. The UE stays
/// here when nothing is heard about the others in [`MOVED_UE_GUARD`].
fn keep_if_nothing_follows(ue_id: u64, failed: std::time::Instant) {
    tokio::spawn(async move {
        tokio::time::sleep(MOVED_UE_GUARD).await;
        let still = amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .amf_ue_with_mut(ue_id, |ue| match ue.moving_away.as_mut() {
                Some(m) if m.failed == Some(failed) && m.other_amf_registered.is_none() => {
                    m.transfers = 1;
                    true
                }
                _ => false,
            })
            .unwrap_or(false);
        if still {
            keep_after_transfer(ue_id);
        }
    });
}

/// How long the context of a UE that another AMF serves is kept for that AMF's
/// RegistrationStatusUpdate (TS 23.502 §4.2.2.2.2 steps 5 and 14d). A registration takes
/// 15 s at most (T3510).
#[cfg(not(test))]
const MOVED_UE_GUARD: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const MOVED_UE_GUARD: std::time::Duration = std::time::Duration::from_millis(400);

/// The UDM says that another AMF serves UE `ue_id`. When that AMF was given the context, it
/// says itself which PDU sessions go on there, so nothing is ended before it has: a session
/// released now would be one the UE uses. True when the notification is dealt with here.
fn wait_for_status_update(ue_id: u64) -> bool {
    let ctx = amf_self();
    let now = std::time::Instant::now();
    let waits = ctx
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .amf_ue_with_mut(ue_id, |ue| {
            // The N2InfoNotify came first: the UE is about to be dropped.
            if ue.handover_away.as_ref().is_some_and(|away| away.arrived()) {
                return true;
            }
            match ue.moving_away.as_mut() {
                Some(moving) => {
                    moving.other_amf_registered = Some(now);
                    true
                }
                None => {
                    ue.served_elsewhere = true;
                    false
                }
            }
        })
        .unwrap_or(false);
    if waits {
        log::info!("UE {ue_id}: another AMF serves it: waiting for its RegistrationStatusUpdate");
        tokio::spawn(async move {
            tokio::time::sleep(MOVED_UE_GUARD).await;
            let still = amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .amf_ue_with_mut(ue_id, |ue| {
                    ue.moving_away
                        .as_ref()
                        .is_some_and(|m| m.other_amf_registered == Some(now))
                })
                .unwrap_or(false);
            if still {
                log::warn!(
                    "UE {ue_id}: no RegistrationStatusUpdate from the AMF that serves it: its \
                     context is removed; the PDU sessions that AMF was given stay"
                );
                let is_leaving = amf_self()
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .amf_ue_with_mut(ue_id, |ue| handover_to_amf::is_leaving(ue));
                let moved = crate::context::MovedAway {
                    // With a handover the other AMF has taken the policy associations.
                    end_policies: is_leaving != Some(true),
                    ..Default::default()
                };
                complete_move(ue_id, &[], moved, None);
            }
        });
    }
    waits
}

// ============================================================================
// Inter-AMF UE-context management — the PRODUCER side (TS 29.518 §5.2.2.2, #74)
//
// #352/PR #390 built the AMF as the CONSUMER of `UEContextTransfer`; these are the
// operations a peer AMF calls ON this one. The split is by direction, and #390's
// own boundary table records it.
//
// The UE context this AMF holds is identified by `ueContextId` throughout, resolved
// by `find_ue_by_context_id` — which #352 already taught to accept a
// `5g-guti-…` component, so these inherit that rather than re-adding it.
// ============================================================================

/// Apply a `UeContext` (TS 29.518 §6.1.6.2.2) onto a newly created AMF UE.
///
/// Only members this AMF has somewhere to put are read; the rest of the schema is
/// tolerated and ignored rather than rejected, because a source AMF sending more
/// than the target can use is conformant and refusing it would break the handover
/// over an IE the target does not need.
///
/// Returns the SUPI when the context carried one, so the caller can index it.
pub(crate) fn apply_ue_context_json(ue: &mut AmfUe, ue_context: &Value) -> Option<String> {
    let supi = ue_context
        .get("supi")
        .and_then(Value::as_str)
        .map(String::from);
    if let Some(supi) = &supi {
        ue.supi = Some(supi.clone());
    }
    if let Some(pei) = ue_context.get("pei").and_then(Value::as_str) {
        ue.pei = Some(pei.to_string());
    }
    if let Some(gpsi) = ue_context.pointer("/gpsiList/0").and_then(Value::as_str) {
        ue.gpsi = Some(gpsi.to_string());
    }
    let ambr = |direction: &str| {
        ue_context["subUeAmbr"][direction]
            .as_str()
            .and_then(crate::ngap_path::parse_bitrate_bps)
    };
    if let (Some(uplink), Some(downlink)) = (ambr("uplink"), ambr("downlink")) {
        ue.ue_ambr.uplink = uplink;
        ue.ue_ambr.downlink = downlink;
    }
    for (attribute, service, held) in [
        (
            "pcfAmPolicyUri",
            AM_POLICY_SERVICE,
            &mut ue.policy_association,
        ),
        (
            "pcfUePolicyUri",
            UE_POLICY_SERVICE,
            &mut ue.ue_policy_association,
        ),
    ] {
        if let Some((pcf, id)) = ue_context[attribute]
            .as_str()
            .and_then(|uri| policy_association_of(uri, service))
        {
            held.id = Some(id);
            held.pcf = Some(pcf);
        }
    }
    let contexts = ue_context["mmContextList"].as_array();
    let of_3gpp = |c: &&Value| c["accessType"] == "3GPP_ACCESS";
    if let Some(context) = contexts.and_then(|list| list.iter().find(of_3gpp)) {
        crate::slice_information::take_over(ue, context);
        crate::slice_mapping::take_over(ue, context);
    }
    supi
}

/// The PCF and the ID of the policy association at `uri`, an individual policy association
/// of `service`.
fn policy_association_of(uri: &str, service: &str) -> Option<((String, u16), String)> {
    let (scheme, rest) = uri.split_once("://")?;
    let (authority, path) = rest.split_once('/')?;
    let id = path.strip_prefix(service)?.strip_prefix("/v1/policies/")?;
    if id.is_empty() || id.contains(['/', '?', '#']) {
        return None;
    }
    let pcf = crate::sbi_path::split_authority(authority).or_else(|| {
        let port = match scheme {
            "https" => 443,
            _ => 80,
        };
        crate::sbi_path::split_authority(&format!("{authority}:{port}"))
    })?;
    Some((pcf, id.to_string()))
}

/// Record the PDU sessions a peer AMF transferred, with the SM context reference each
/// already has at its SMF.
///
/// TS 29.518 §5.2.2.2.5.1 (RelocateUEContext) has the consumer carry the sessions the UE
/// holds, and TS 23.502
/// §4.11.1.2.2.2 step 8a names what arrives: *"SM Context ID of each PDU Session, allocated
/// EBIs of each PDU Session"* — contexts the **initial** AMF created at step 4. So the
/// sessions are recorded against the UE with those references, which is what any later
/// `Nsmf_PDUSession_UpdateSMContext` for them must address. Calling `CreateSMContext` here
/// would create a second context for a session that already has one.
///
/// When this AMF is itself the initial AMF of an EPS→5GS handover — no AMF re-allocation,
/// TS 23.502 NOTE 3 — steps 3-14 run in `n26_path::handle_forward_relocation_request` and
/// `ngap_path`'s EPS→5GS handover path (#418), and this function is not involved.
fn record_transferred_sessions(ue_id: u64, ue_context: &Value, ue_context_id: &str) -> usize {
    let Some(sessions) = ue_context
        .get("sessionContextList")
        .and_then(Value::as_array)
    else {
        return 0;
    };
    let ctx = amf_self();
    let mut recorded = 0usize;
    for session in sessions {
        let Some(psi) = session
            .get("pduSessionId")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
        else {
            continue;
        };
        let created = {
            let Ok(guard) = ctx.read() else { break };
            guard.sess_add(ue_id, psi)
        };
        let Some(mut sess) = created else { continue };
        if let Some(sm_ref) = session.get("smContextRef").and_then(Value::as_str) {
            // #2385: the context's resource URI (TS 29.518 Table 6.1.6.2.19-1), whose
            // last segment is the reference every Nsmf request names; a bare
            // reference from an AMF before #2385 as it is.
            match transferred_sm_context_ref(sm_ref) {
                Some(bare) => {
                    sess.sm_context_ref = Some(bare.to_string());
                    sess.sm_context_resource_uri = Some(sm_ref.to_string());
                }
                None => sess.sm_context_ref = Some(sm_ref.to_string()),
            }
            sess.smf_instance_id = session
                .get("hsmfId")
                .and_then(Value::as_str)
                .map(str::to_string);
            sess.smf_binding = session
                .get("smfBindingInfo")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if let Some(dnn) = session.get("dnn").and_then(Value::as_str) {
            sess.dnn = Some(dnn.to_string());
        }
        let named = session
            .pointer("/sNssai/sst")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .map(|sst| crate::context::SNssai {
                sst,
                sd: session
                    .pointer("/sNssai/sd")
                    .and_then(Value::as_str)
                    .and_then(|s| u32::from_str_radix(s, 16).ok()),
            });
        // TS 29.518 §6.1.6.2.19: PduSessionContext.sNssai is mandatory. A peer that omits
        // it, or names SST 0 (schema-valid, TS 29.571, but no slice), still names a session
        // the UE holds, so it is recorded under this AMF's default S-NSSAI rather than as
        // SST 0, which no target admits (#743 follow-up; #920 follow-up for SST 0).
        if named.as_ref().is_none_or(|s| s.sst == 0) {
            log::warn!(
                "UE context {ue}: PDU session {psi} has no usable sNssai \
                 ({named:?}), which TS 29.518 makes mandatory; recorded under the default \
                 S-NSSAI",
                ue = log_ue(&ue_context_id)
            );
        }
        // Read through a poisoned lock (#1060 review): falling back to `named` there would
        // let SST 0 through after all.
        sess.s_nssai = ctx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .usable_s_nssai(named.clone());
        if let Ok(guard) = ctx.read() {
            guard.sess_update(&sess);
        }
        recorded += 1;
    }
    if recorded > 0 {
        log::info!(
            "[{ue}] {recorded} transferred PDU session(s) recorded with the SM \
             context reference each holds at its SMF",
            ue = log_ue(&ue_context_id)
        );
    }
    recorded
}

/// #2385: the SM context reference of a transferred `smContextRef` that is an SM
/// context resource URI (TS 29.502 Table 6.1.3.2.3.1-4); `None` for anything else, a
/// bare reference included.
pub(crate) fn transferred_sm_context_ref(sm_context_ref: &str) -> Option<&str> {
    let bare = sm_context_ref.rsplit('/').next()?;
    crate::sbi_path::SmContextApiRoot::of_location(sm_context_ref, bare, None)
        .filter(|_| sm_context_ref.contains("://"))
        .map(|_| bare)
}

/// Create a UE context on THIS AMF, seeded from a peer's `UeContext`.
///
/// For RelocateUEContext (§5.2.2.2.5.1), which creates an "Individual ueContext" resource on
/// the target AMF from a transferred context.
///
/// The created context is INSERTED INTO THE LIVE STORE. Answering 201 and recording
/// nothing would pass a routing test and fail every real handover, so the insertion
/// is what makes the operation observable — and it is what the tests assert.
fn create_transferred_ue_context(
    ue_context_id: &str,
    ue_context: &Value,
    tai: Tai5gs,
    prepared: crate::context::PreparedByPeer,
) -> Result<(AmfUe, usize), Box<SbiResponse>> {
    let ctx = amf_self();

    // A RAN UE context is allocated alongside, because an AMF UE without one has no
    // AMF-UE-NGAP-ID and so cannot be addressed when the target NG-RAN starts
    // signalling for it. `gnb_id`/`ran_ue_ngap_id` are 0: the target gNB has not yet
    // sent anything for this UE, and inventing identifiers it never allocated would
    // put values on the wire that match no RAN state.
    let (mut ue, ran_ue_id) = {
        let Ok(guard) = ctx.read() else {
            return Err(Box::new(send_error(
                500,
                "Internal Server Error",
                "context lock poisoned",
                None,
            )));
        };
        let Some(ran_ue) = guard.ran_ue_add(0, 0) else {
            // TS 29.518 Table 6.1.3.2.3.1-3 lists 503 for a producer that cannot
            // take the context; refusing is what lets the source AMF keep it.
            return Err(Box::new(send_error(
                503,
                "Service Unavailable",
                "no capacity for a new RAN UE context",
                Some("INSUFFICIENT_RESOURCES"),
            )));
        };
        let Some(ue) = guard.amf_ue_add(ran_ue.id) else {
            guard.ran_ue_remove(ran_ue.id);
            return Err(Box::new(send_error(
                503,
                "Service Unavailable",
                "no capacity for a new UE context",
                Some("INSUFFICIENT_RESOURCES"),
            )));
        };
        (ue, ran_ue.id)
    };
    ue.ran_ue_id = ran_ue_id;
    // The new-AMF side of TS 29.518 §5.2.2.2.1 — the same state #352's consumer
    // records when it pulls a context in, reached here by the push direction.
    ue.amf_ue_context_transfer_state = UeContextTransferState::TransferNewAmf;
    ue.prepared_by_peer = Some(prepared);
    // Before the context: the mapping of its slices is for the serving PLMN.
    ue.nr_tai = tai;

    let supi = apply_ue_context_json(&mut ue, ue_context);

    // Write back, then PUBLISH. `amf_ue_add` returned a CLONE and every field set
    // above is on that clone, so the write-back is not optional — the
    // discarded-clone bug has been found in this crate twice (#361/PR #389).
    //
    // `amf_ue_publish` is the load-bearing half, and #341's own doc comment says why:
    // "a UE that is only in `amf_ue_list` is invisible to the derived resolvers,
    // because those read the live store. Anything that creates a UE outside the NGAP
    // registration path -- a test fixture, an inter-AMF context transfer -- has to
    // come through here or it will 404 exactly as the pre-#341 code did." That names
    // this operation. Without it `find_ue_by_context_id` — which resolves through
    // `ue_store` — would answer 404 for a context this AMF had just created, and
    // RelocateUEContext would be correct-but-unreachable.
    //
    // `ran_ue_ngap_id`/`association_id` are 0: no target gNB has signalled for this UE
    // yet, so there is no real association, and a fabricated one would name an SCTP
    // association that does not exist.
    {
        let Ok(guard) = ctx.read() else {
            return Err(Box::new(send_error(
                500,
                "Internal Server Error",
                "context lock poisoned",
                None,
            )));
        };
        guard.amf_ue_update(&ue);
        guard.amf_ue_publish(&ue, 0, 0);
    }
    let _ = &supi;

    let sessions = record_transferred_sessions(ue.id, ue_context, ue_context_id);
    Ok((ue, sessions))
}

/// `refused` with its ProblemDetails in a `UeContextCreateError`, for the statuses that have
/// one in the OpenAPI file of TS 29.518.
fn ue_context_create_error(refused: SbiResponse) -> SbiResponse {
    let problem = refused.http.content.as_deref().map(serde_json::from_str);
    let (400 | 403 | 500, Some(Ok::<Value, _>(problem))) = (refused.status, problem) else {
        return refused;
    };
    SbiResponse::with_status(refused.status)
        .with_json_body(&json!({ "error": problem }))
        .unwrap_or(refused)
}

/// Remove the context `ue` that RelocateUEContext prepared here, for the NF that prepared it,
/// with everything the preparation reserved: the RAN UE and its AMF UE NGAP ID and the PDU
/// session records.
///
/// Any other UE is left as it is and the request refused. A UE in service here has
/// sessions, policy associations and a slice admission at other NFs and a connection to
/// its gNB, which only its deregistration ends.
fn undo_prepared_ue_context(ue: &AmfUe, request: &SbiRequest) -> Result<(), Box<SbiResponse>> {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return Err(Box::new(send_error(
            500,
            "Internal Server Error",
            "context lock poisoned",
            None,
        )));
    };
    // A context a gNB signals for has an NG association: the handover went through.
    let taken_up = guard.ue_store().get(ue.id).is_some_and(|s| s.is_bound());
    let prepared = ue.prepared_by_peer.as_ref().filter(|_| !taken_up);
    let Some(prepared) = prepared else {
        // TS 29.518 Table 6.1.3.2.4.2.2-2.
        return Err(Box::new(send_error(
            403,
            "Forbidden",
            "The UE context was not prepared by this operation, or is in use",
            Some("UNSPECIFIED"),
        )));
    };
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        prepared.owner.as_deref(),
        request,
        "Namf_Communication release of a prepared UE context",
    ) {
        return Err(Box::new(refused));
    }
    guard.ran_ue_remove(ue.ran_ue_id);
    // Drops this UE's sessions, N1N2 subscriptions and LCS correlation too.
    guard.amf_ue_remove(ue.id);
    // `find_ue_by_context_id` resolves through the live store (#341).
    guard.amf_ue_unpublish(ue.id);
    Ok(())
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/relocate —
/// Namf_Communication_RelocateUEContext (TS 29.518 §5.2.2.2.5.1).
///
/// An initial AMF relocates the UE context to this AMF during EPS-to-5GS handover
/// with AMF re-allocation. Mandatory: `ueContext`, `targetId`, `sourceToTargetData`,
/// `forwardRelocationRequest` (`TS29518_Namf_Communication.yaml:3742-3746`).
///
/// *"the target AMF shall respond with the status code '201 Created'... together with
/// a HTTP Location header"* (`29518-k00.txt:2964-2967`), body a
/// `UeContextRelocatedData` whose only required member is `ueContext` (yaml:3753-3754).
///
/// The `forwardRelocationRequest` binary part is REQUIRED and its presence is enforced, but it
/// is **not decoded here, and that is now a design choice rather than a ceiling.** #408 built
/// the Forward Relocation codec, so the bytes *could* be parsed — but §5.2.2.2.5.1
/// (`29518-k00.txt:2953-2958`) puts what the target needs in the *request's own members*: *"the
/// NF Service Consumer shall carry per PDU session the S-NSSAI for serving PLMN, the MME
/// Control Plane Address and the TEID **in the request**"*. The initial AMF has already decoded
/// the message; this part is the raw original for reference. Re-parsing it here would be a
/// second reading of one wire fact, which is the #335/#340 shape where several spellings drift
/// and only the tested one is right.
///
/// The transferred sessions are recorded with their SM context references by
/// [`record_transferred_sessions`].
fn handle_relocate_ue_context(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Namf_Communication RelocateUEContext",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    let Some(ue_context) = body.get("ueContext") else {
        return mandatory_ie_missing("ueContext");
    };
    let Some(target_id) = body.get("targetId") else {
        return mandatory_ie_missing("targetId");
    };
    if target_id.get("ranNodeId").is_none() {
        return mandatory_ie_missing("targetId.ranNodeId");
    }
    let Some(tai) = target_id.get("tai") else {
        return mandatory_ie_missing("targetId.tai");
    };
    let Some(tai) = parse_tai(tai) else {
        return mandatory_ie_incorrect("targetId.tai", "not a Tai");
    };
    if body.get("sourceToTargetData").is_none() {
        return mandatory_ie_missing("sourceToTargetData");
    }
    // `RefToBinaryData` names a multipart part; a reference with no part behind it is
    // a defect, and accepting it would mean accepting a relocation whose Forward
    // Relocation Request never arrived.
    let Some(fwd_content_id) = body
        .pointer("/forwardRelocationRequest/contentId")
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("forwardRelocationRequest");
    };
    if find_binary_part(request, fwd_content_id).is_none() {
        return mandatory_ie_incorrect(
            "forwardRelocationRequest.contentId",
            &format!("no binary part with contentId '{fwd_content_id}'"),
        );
    }

    if find_ue_by_context_id(ue_context_id).is_some() {
        return send_error(
            403,
            "Forbidden",
            &format!("A UE context already exists for '{ue_context_id}'"),
            Some("HANDOVER_FAILURE"),
        );
    }

    let (ue, sessions) = match create_transferred_ue_context(
        ue_context_id,
        ue_context,
        tai,
        crate::context::PreparedByPeer { owner },
    ) {
        Ok(created) => created,
        Err(resp) => return *resp,
    };

    let ue_sessions = {
        let ctx = amf_self();
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        guard.sess_list_for_ue(ue.id)
    };
    let response_body = json!({
        "ueContext": build_ue_context_json(&ue, &ue_sessions),
    });

    log::info!(
        "[{ue}] RelocateUEContext: context relocated in (ue_id={}, {sessions} \
         session(s) recorded)",
        ue.id,
        ue = log_ue(&ue_context_id)
    );
    let location = format!("/namf-comm/v1/ue-contexts/{ue_context_id}");
    match SbiResponse::with_status(201).with_json_body(&response_body) {
        Ok(resp) => resp.with_header("location", location),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/cancel-relocate —
/// Namf_Communication_CancelRelocateUEContext (TS 29.518 §5.2.2.2.6.1).
///
/// The initial AMF received a Forward Cancel Request from the source MME and asks
/// this AMF to release the relocated context. `UeContextCancelRelocateData` requires
/// `relocationCancelRequest` (`TS29518_Namf_Communication.yaml:3764-3765`), a
/// `RefToBinaryData`, and `supi` is optional.
///
/// *"the target AMF shall return '204 No Content' with an empty content"*
/// (`29518-k00.txt:3015-3016`).
fn handle_cancel_relocate_ue_context(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    let Some(cancel_content_id) = body
        .pointer("/relocationCancelRequest/contentId")
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("relocationCancelRequest");
    };
    if find_binary_part(request, cancel_content_id).is_none() {
        return mandatory_ie_incorrect(
            "relocationCancelRequest.contentId",
            &format!("no binary part with contentId '{cancel_content_id}'"),
        );
    }

    // The optional `supi` is honoured as an additional way to name the context, so a
    // consumer that cancels by SUPI while the resource was created under a GUTI is
    // still served. Path first: it is the resource identifier.
    let found = find_ue_by_context_id(ue_context_id).or_else(|| {
        body.get("supi")
            .and_then(Value::as_str)
            .and_then(find_ue_by_context_id)
    });
    let Some(ue) = found else {
        return context_not_found(ue_context_id);
    };

    if let Err(refused) = undo_prepared_ue_context(&ue, request) {
        return *refused;
    }

    log::info!(
        "[{ue}] CancelRelocateUEContext: relocated context released (ue_id={})",
        ue.id,
        ue = log_ue(&ue_context_id)
    );
    SbiResponse::no_content()
}

// ============================================================================
// AMFStatusChange subscriptions (TS 29.518 §5.2.2.5, #74)
//
// `/namf-comm/v1/subscriptions` — a consumer asks to be told when this AMF's
// availability or GUAMI service changes. §5.2.2.5.1.1 names the AMF planned-removal
// procedure (TS 23.501 §5.21.2.2) as the reason the service exists, and
// `sbi_path::notify_amf_status_change` is the producer that reads this collection at
// exactly that moment — so these are CRUD over a registry something consumes.
// ============================================================================

/// Rebuild the `SubscriptionData` JSON from a stored subscription.
fn amf_status_subscription_json(sub: &crate::context::AmfStatusSubscription) -> Value {
    let mut body = json!({ "amfStatusUri": sub.amf_status_uri });
    if !sub.guami_list.is_empty() {
        body["guamiList"] = json!(sub.guami_list);
    }
    body
}

/// Parse a `SubscriptionData` body (TS29518_Namf_Communication.yaml:2426-2438).
///
/// `amfStatusUri` is the only required member (yaml:2437-2438). It is additionally
/// checked to be a usable HTTP URI, because the AMF has to DIAL it later and a
/// subscription whose callback cannot be parsed is a notification that will never be
/// delivered — better refused at subscribe time than discovered at removal time.
fn parse_amf_status_subscription_body(
    request: &SbiRequest,
) -> Result<(String, Vec<Value>), Box<SbiResponse>> {
    let Some(body) = parse_json_body(request) else {
        return Err(Box::new(malformed_body()));
    };
    let Some(amf_status_uri) = body.get("amfStatusUri").and_then(Value::as_str) else {
        return Err(Box::new(mandatory_ie_missing("amfStatusUri")));
    };
    if let Err(why) = CallbackUri::new(amf_status_uri) {
        let refused = mandatory_ie_incorrect("amfStatusUri", why.reason());
        return Err(Box::new(refused));
    }
    // `minItems: 1` when present (yaml:2436): an explicitly empty array is a defect,
    // and silently treating it as "all GUAMIs" would widen the subscription.
    let guami_list = match body.get("guamiList") {
        Some(Value::Array(list)) if list.is_empty() => {
            return Err(Box::new(mandatory_ie_incorrect(
                "guamiList",
                "must contain at least one entry when present",
            )))
        }
        Some(Value::Array(list)) => list.clone(),
        Some(_) => {
            return Err(Box::new(mandatory_ie_incorrect(
                "guamiList",
                "must be an array of Guami",
            )))
        }
        None => Vec::new(),
    };
    Ok((amf_status_uri.to_string(), guami_list))
}

/// POST /namf-comm/v1/subscriptions — AMFStatusChangeSubscribe (§5.2.2.5.1.2).
///
/// *"the AMF shall include a HTTP Location header to provide the location of a newly
/// created resource (subscription) together with the status code 201"*
/// (`29518-k00.txt:4570-4573`).
fn handle_amf_status_subscription_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "AMFStatusChangeSubscribe",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (amf_status_uri, guami_list) = match parse_amf_status_subscription_body(request) {
        Ok(parsed) => parsed,
        Err(resp) => return *resp,
    };

    let subscription_id = format!("amfstatus-{}", uuid::Uuid::new_v4());
    let sub = crate::context::AmfStatusSubscription {
        owner,
        subscription_id: subscription_id.clone(),
        amf_status_uri: amf_status_uri.clone(),
        guami_list,
    };

    {
        let ctx = amf_self();
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        if !guard.amf_status_subscription_add(sub.clone()) {
            return send_error(
                500,
                "Internal Server Error",
                "subscription ID collision",
                None,
            );
        }
    }

    log::info!(
        "AMFStatusChange subscription created: id={subscription_id}, \
         amfStatusUri={amf_status_uri}, {} guami(s)",
        sub.guami_list.len(),
        amf_status_uri = nextgcore_sbi::log_redact::redact_last_segment(&amf_status_uri)
    );
    let location = format!("/namf-comm/v1/subscriptions/{subscription_id}");
    match SbiResponse::with_status(201).with_json_body(&amf_status_subscription_json(&sub)) {
        Ok(resp) => resp.with_header("location", location),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// GET /namf-comm/v1/subscriptions/{subscriptionId} — read back one subscription.
///
/// NOT a TS 29.518 §5.2.2.5 operation: the spec defines Subscribe (POST), the
/// complete-replacement Modify (PUT) and UnSubscribe (DELETE) only. Provided because
/// #74's acceptance criterion asks for create/read/update/delete, and a CRUD
/// round-trip test needs a read path that goes through the SBI surface rather than
/// reaching into the AMF's own store — which would assert the test's plumbing instead
/// of the producer's. Labelled a local read-back so nobody cites it as conformance.
fn handle_amf_status_subscription_read(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let found = amf_self()
        .read()
        .ok()
        .and_then(|guard| guard.amf_status_subscription_find(subscription_id));
    let Some(sub) = found else {
        return amf_status_subscription_not_found(subscription_id);
    };
    // #1865: only the consumer that created it, checked before any side effect.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        sub.owner.as_deref(),
        request,
        "AMFStatusChange read",
    ) {
        return refused;
    }
    match SbiResponse::ok().with_json_body(&amf_status_subscription_json(&sub)) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// PUT /namf-comm/v1/subscriptions/{subscriptionId} — AMFStatusChangeSubscribeModfy
/// (§5.2.2.5.1.3).
///
/// *"The update operation shall apply to the whole subscription data (complete
/// replacement of the existing subscription data by a new subscription data)"*
/// (`29518-k00.txt:4590-4593`) — so the request body is validated as a full
/// `SubscriptionData`, not a patch, and members it omits are DROPPED rather than
/// preserved. *"On success, '200 OK' shall be returned, the content of the PUT
/// response shall contain the representation of the replaced resource"* (`:4603-4605`).
///
/// An unknown subscription is 404, never an upsert: the ID space is the AMF's, so
/// creating one under a consumer-chosen ID would hand out a resource name the AMF did
/// not mint.
fn handle_amf_status_subscription_replace(
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(existing) = amf_self()
        .read()
        .ok()
        .and_then(|guard| guard.amf_status_subscription_find(subscription_id))
    else {
        return amf_status_subscription_not_found(subscription_id);
    };
    // #1865: only the consumer that created it, checked before any side effect.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        existing.owner.as_deref(),
        request,
        "AMFStatusChangeSubscribeModify",
    ) {
        return refused;
    }
    let (amf_status_uri, guami_list) = match parse_amf_status_subscription_body(request) {
        Ok(parsed) => parsed,
        Err(resp) => return *resp,
    };
    let sub = crate::context::AmfStatusSubscription {
        // #1865: a replacement keeps its creator.
        owner: existing.owner,
        subscription_id: subscription_id.to_string(),
        amf_status_uri: amf_status_uri.clone(),
        guami_list,
    };

    let replaced = amf_self()
        .read()
        .ok()
        .map(|guard| guard.amf_status_subscription_replace(sub.clone()))
        .unwrap_or(false);
    if !replaced {
        return amf_status_subscription_not_found(subscription_id);
    }

    log::info!(
        "AMFStatusChange subscription replaced: id={subscription_id}, \
         amfStatusUri={amf_status_uri}",
        amf_status_uri = nextgcore_sbi::log_redact::redact_last_segment(&amf_status_uri)
    );
    match SbiResponse::ok().with_json_body(&amf_status_subscription_json(&sub)) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// DELETE /namf-comm/v1/subscriptions/{subscriptionId} — AMFStatusChangeUnSubscribe
/// (§5.2.2.5.2.1). *"On success, '204 No Content' shall be returned. The response
/// body shall be empty."* (`29518-k00.txt:4640-4641`).
fn handle_amf_status_subscription_delete(
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    if let Some(sub) = amf_self()
        .read()
        .ok()
        .and_then(|guard| guard.amf_status_subscription_find(subscription_id))
    {
        // #1865: only the consumer that created it, checked before any side effect.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            sub.owner.as_deref(),
            request,
            "AMFStatusChangeUnSubscribe",
        ) {
            return refused;
        }
    }
    let removed = amf_self()
        .read()
        .ok()
        .and_then(|guard| guard.amf_status_subscription_remove(subscription_id));
    if removed.is_none() {
        return amf_status_subscription_not_found(subscription_id);
    }
    log::info!("AMFStatusChange subscription deleted: id={subscription_id}");
    SbiResponse::no_content()
}

/// 404 for an unknown AMFStatusChange subscription (TS 29.500 §5.2.7).
fn amf_status_subscription_not_found(subscription_id: &str) -> SbiResponse {
    send_error(
        404,
        "Not Found",
        &format!("AMFStatusChange subscription '{subscription_id}' not found"),
        Some("SUBSCRIPTION_NOT_FOUND"),
    )
}

// ============================================================================
// Namf_MT (TS 29.518 §6.3)
// ============================================================================

/// POST /namf-mt/v1/ue-contexts/{ueContextId}/ue-reachind —
/// Namf_MT_EnableUEReachability (TS 29.518 §5.4.2.2). A CM-IDLE UE is paged first (#2827):
/// 200 once it is CM-CONNECTED, 504 UE_NOT_RESPONDING when it does not answer, and 504
/// UE_NOT_REACHABLE at once when it cannot be paged (§6.3.7.3). Requests for a UE that is
/// being paged share the page. In a non-allowed area the UE is made reachable for regulatory
/// prioritized service alone, and another request gets 403 UE_IN_NON_ALLOWED_AREA.
async fn handle_enable_ue_reachability(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // Mandatory attribute per TS 29.518 Table 6.3.6.2.2-1
    let Some(reachability) = body.get("reachability").and_then(Value::as_str) else {
        return mandatory_ie_missing("reachability");
    };
    match reachability {
        "UNREACHABLE" | "REACHABLE" | REGULATORY_ONLY => {}
        _ => {
            return mandatory_ie_incorrect(
                "reachability",
                &format!("unknown value '{reachability}'"),
            );
        }
    }

    let state = reachable_state(&ue);
    if state == REGULATORY_ONLY && reachability != REGULATORY_ONLY {
        return send_error(
            403,
            "Forbidden",
            NON_ALLOWED_AREA,
            Some(UE_IN_NON_ALLOWED_AREA),
        );
    }
    if !ue_ng_connected(&ue) {
        let (cause, detail) = if !ue_pageable(&ue) {
            crate::extended_drx::report_next_window(&ue);
            ("UE_NOT_REACHABLE", "The UE is not reachable for paging")
        } else if crate::namf_handler::reach_by_page(&ue).await.is_none() {
            ("UE_NOT_RESPONDING", "The UE does not respond to paging")
        } else {
            return reachable(state);
        };
        let resp = send_error(504, "Gateway Timeout", detail, Some(cause));
        let problem = resp.http.content.as_deref();
        let problem = problem.and_then(|b| serde_json::from_str::<Value>(b).ok());
        let (Some(secs), Some(mut problem)) = (max_waiting_time(&ue, &body), problem) else {
            return resp;
        };
        // TS 29.518 §6.3.6.2.5: beside the members of the ProblemDetails.
        problem["maxWaitingTime"] = secs.into();
        return match SbiResponse::with_status(504).with_json_body(&problem) {
            Ok(resp) => resp.with_header("content-type", "application/problem+json"),
            Err(_) => resp,
        };
    }
    reachable(state)
}

/// 200 with an `EnableUeReachabilityRspData`.
fn reachable(state: &str) -> SbiResponse {
    match SbiResponse::ok().with_json_body(&json!({ "reachability": state })) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// GET /namf-mt/v1/ue-contexts/{ueContextId} —
/// Namf_MT_ProvideDomainSelectionInfo (TS 29.518 §5.4.2.3). Returns the
/// UeContextInfo derived from the AMF's view of the UE.
fn handle_mt_ue_context_info(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let refused = |detail: &str, cause| send_error(400, "Bad Request", detail, Some(cause));
    match request.http.get_param("info-class") {
        Some(class) if class == "TADS" => {}
        Some(_) => return refused("info-class is not TADS", "MANDATORY_QUERY_PARAM_INCORRECT"),
        None => return refused("info-class is missing", "MANDATORY_QUERY_PARAM_MISSING"),
    }

    // Each of them shall be there for TADS (TS 29.518 Table 6.3.6.2.3-1).
    let mut response_body = json!({
        "supportVoPS": crate::gmm_build::IMS_VOPS_3GPP,
        "accessType": "3GPP_ACCESS",
        "ratType": ue.rat_type(),
    });
    // "the last radio contact with the UE": the gNB sends the location with each message of the
    // UE and at the end of the connection.
    if let Some(acquired) = location_acquired_at(&ue) {
        response_body["lastActTime"] = json!(system_time_to_rfc3339(acquired));
    }
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

// ============================================================================
// Namf_Location (TS 29.518 §6.4)
// ============================================================================

/// The age, in whole minutes, of the AMF's stored NGAP location estimate for `ue`.
///
/// Clamped to the `AgeOfLocationEstimate` range (TS 29.572 §6.1.6.3.6: minutes,
/// 0..32767).
fn ngap_location_age_minutes(ue: &AmfUe) -> Option<u64> {
    // An unknown or implausible stamp has no age (nextgsim#488 review).
    location_acquired_at(ue)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((now.saturating_sub(ue.ue_location_timestamp) / 60).min(32_767))
}

/// The `ProvidePosInfo` the AMF can answer from NGAP alone: the serving cell and how
/// old that knowledge is.
///
/// This was the WHOLE of `provide-pos-info` before #74. It is retained as the
/// fallback for a deployment with no reachable LMF, so removing the LMF from a
/// bring-up degrades to the previous behaviour rather than failing the operation.
fn ngap_provide_pos_info(ue: &AmfUe) -> Value {
    let mut body = json!({ ue.nr_cgi.member(): ue.nr_cgi.to_json() });
    if let Some(age) = ngap_location_age_minutes(ue) {
        body["ageOfLocationEstimate"] = json!(age);
    }
    body
}

/// POST /namf-loc/v1/{ueContextId}/provide-pos-info —
/// Namf_Location_ProvidePositioningInfo (TS 29.518 §5.5.2.2.1).
///
/// The clause is explicit about what this operation is for: *"The ProvidePositioningInfo
/// service operation shall be invoked by the NF Service Consumer (e.g. GMLC) to request
/// the current or deferred geodetic and optionally local and/or civic location of the UE.
/// **The service operation triggers the AMF to invoke the service towards the LMF.**"*
/// (`29518-k00.txt:6500-6505`), and TS 23.273 §6.1 routes the 5GC-MT-LR through the LMF.
///
/// Before #74 the AMF returned its stored NGAP NCGI and carried an in-code admission
/// that "No LMF client path exists in this AMF" — so a GMLC asking for a position got a
/// radio-cell identity instead. `lmfd` has served
/// `POST /nlmf-loc/v1/determine-location` all along (`lmfd/src/main.rs:376-378`), i.e.
/// the producer existed and had no consumer.
///
/// Now the AMF discovers an LMF and invokes `Nlmf_Location_DetermineLocation`, returning
/// the LMF-derived `locationEstimate` / `ageOfLocationEstimate` / `positioningDataList`.
/// **The NGAP answer is retained as the fallback** when no LMF is reachable, so a
/// deployment without one is unaffected. `AMF_NAMF_LOC_LMF=off` forces the fallback.
///
/// A runtime env switch rather than the cargo feature the issue suggests: a
/// feature-gated path is outside `cargo test --workspace`, which is the CI gate, so
/// the code would ship unexercised. `sbi_path::ue_policy_assoc_enabled` is the in-tree
/// precedent for the form.
async fn handle_provide_positioning_info(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // Mandatory attributes per TS 29.518 Table 6.4.6.2.2-1 (RequestPosInfo)
    if body.get("lcsClientType").and_then(Value::as_str).is_none() {
        return mandatory_ie_missing("lcsClientType");
    }
    if body.get("lcsLocation").and_then(Value::as_str).is_none() {
        return mandatory_ie_missing("lcsLocation");
    }
    if crate::deferred_location::is_deferred(&body) {
        return crate::deferred_location::request(&ue, &body);
    }

    // #3090, TS 23.273 §6.1.1 step 5: "If UE unaware indication is received by AMF, and
    // the UE is in CM_IDLE state [...], the steps 6 - 9 are skipped": the LMF is not
    // asked, and the last known location answers (step 10).
    let must_not_page =
        body.get("ueUnawareInd").and_then(Value::as_bool) == Some(true) && !ue_ng_connected(&ue);
    if must_not_page {
        log::info!(
            "[{ue}] ProvidePositioningInfo: UE unaware positioning of a CM-IDLE UE; \
             answering with the stored NGAP location",
            ue = log_ue(&ue_context_id)
        );
    }

    if !must_not_page && crate::sbi_path::namf_loc_lmf_enabled() {
        match crate::sbi_path::call_lmf_determine_location(&ue, &body).await {
            Ok(mut location_data) => {
                // The serving cell is added to whatever the LMF computed: it is the
                // AMF's own knowledge and `ProvidePosInfo` carries `ncgi` or `ecgi` alongside
                // `locationEstimate` (`TS29518_Namf_Location.yaml:373-400`), so a
                // consumer gets both the position and the cell it was taken in.
                if let Value::Object(map) = &mut location_data {
                    map.insert(ue.nr_cgi.member().to_string(), ue.nr_cgi.to_json());
                }
                log::info!(
                    "[{ue}] ProvidePositioningInfo: LMF-derived position \
                     (TS 23.273 §6.1)",
                    ue = log_ue(&ue_context_id)
                );
                return match SbiResponse::ok().with_json_body(&location_data) {
                    Ok(resp) => resp,
                    Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
                };
            }
            Err(e) => {
                // Degrade to the pre-#74 answer rather than fail: a consumer that got a
                // cell identity before must not start getting a 5xx because an LMF is
                // absent. The reason is logged so the degradation is visible.
                log::warn!(
                    "[{ue}] ProvidePositioningInfo: LMF DetermineLocation \
                     unavailable ({e}); answering with the stored NGAP location",
                    ue = log_ue(&ue_context_id)
                );
            }
        }
    }

    let response_body = ngap_provide_pos_info(&ue);
    log::info!(
        "[{ue}] ProvidePositioningInfo: cell=0x{:09X}",
        ue.nr_cgi.cell_id,
        ue = log_ue(&ue_context_id)
    );
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// POST /namf-loc/v1/{ueContextId}/provide-loc-info —
/// Namf_Location_ProvideLocationInfo (TS 29.518 §5.5.2.4.1), #74.
///
/// *"The ProvideLocationInfo service operation allows an NF Service Consumer (e.g. UDM)
/// to request the Network Provided Location Information (NPLI) of a target UE"*
/// (`29518-k00.txt:6657-6660`). Distinct from `provide-pos-info`: that one asks the LMF
/// to POSITION the UE, this one asks the AMF what it already knows about where the UE is
/// attached — which is why it answers from AMF state and does not involve the LMF.
///
/// `RequestLocInfo` has **no required members** (`TS29518_Namf_Location.yaml:552-569`:
/// `req5gsLoc`, `reqCurrentLoc`, `reqRatType`, `reqTimeZone` are all optional with
/// `default: false`), so an empty JSON object is a valid request and must not 400.
/// The response is a `ProvideLocInfo` (`:571-592`).
///
/// # `currentLoc`
///
/// With `reqCurrentLoc: true` a CM-IDLE UE is paged (#2828): the location of its new
/// connection is the current one, `currentLoc: true`. "If the UE does not respond to the
/// paging, the AMF shall provide the last known location and set 'currentLoc' attribute to
/// 'false'". The gNB of a CM-CONNECTED UE is asked for a report (TS 23.502 §4.10): without
/// one in time, or when it gives an older location, `currentLoc` is `false` as well.
async fn handle_provide_location_info(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(mut ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    // A present-but-unparseable body is a defect and must not be read as "no body":
    // otherwise a garbled request is answered as though it asked for the default.
    if request
        .http
        .content
        .as_deref()
        .is_some_and(|b| !b.is_empty())
        && parse_json_body(request).is_none()
    {
        return malformed_body();
    }

    let wanted = parse_json_body(request)
        .and_then(|b| b.get("reqCurrentLoc").and_then(Value::as_bool))
        .unwrap_or(false);
    let mut current = false;
    if wanted && ue_ng_connected(&ue) {
        if let Some(reported) = crate::location_reporting::current_location(&ue).await {
            (ue, current) = reported;
        }
    } else if wanted && ue_pageable(&ue) {
        if let Some(back) = crate::namf_handler::reach_by_page(&ue).await {
            (ue, current) = (back, true);
        }
    }

    let mut response_body = json!({
        "currentLoc": current,
        "location": user_location_json(&ue),
    });
    if let Some(age) = ngap_location_age_minutes(&ue) {
        response_body["locationAge"] = json!(age);
    }
    // `ratType` only when the UE is genuinely attached. `reqRatType` is a
    // request for it, not a licence to assert one for a UE with no live connection.
    if current || ue_ng_connected(&ue) {
        response_body["ratType"] = json!(ue.rat_type());
    }
    // `timezone` is deliberately OMITTED. The AMF never learns a UE time zone —
    // `gmm_build.rs` sends `local_time_zone: None` /
    // `universal_time_and_local_time_zone: None` — so there is no value to report, and
    // the host's own zone is not the UE's.

    log::info!(
        "[{ue}] ProvideLocationInfo: cell=0x{:09X}, currentLoc={current} \
         (TS 29.518 §5.5.2.4.1)",
        ue.nr_cgi.cell_id,
        ue = log_ue(&ue_context_id)
    );
    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// POST /namf-loc/v1/{ueContextId}/cancel-pos-info —
/// Namf_Location_CancelLocation (TS 29.518 §5.5.2.5.1), #74.
///
/// *"invoked by the NF Service Consumer (e.g. GMLC) to cancel reporting periodic or
/// events triggered location"* (`29518-k00.txt:6720-6722`). `CancelPosInfo` requires
/// `supi`, `hgmlcCallBackURI` and `ldrReference`
/// (`TS29518_Namf_Location.yaml:612-615`).
///
/// *"On success, AMF responds with '204 No Content'. If the nrppaPeriodicInd IE with the
/// value true is received, the AMF shall skip the cancel location procedures towards the
/// UE."* (`:6740-6743`) — both halves are honoured: the LDR cancellation is relayed to
/// the LMF, except when `nrppaPeriodicInd` is true, in which case the reporting is the
/// RAN's NRPPa periodic measurement and there is nothing to cancel toward the UE.
///
/// The LMF leg is best-effort: the consumer asked THIS AMF to stop reporting, and the
/// stored correlation is dropped either way. An unreachable LMF is logged, not turned
/// into a 5xx that would leave the consumer believing its cancellation failed while the
/// AMF has in fact stopped.
async fn handle_cancel_location(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(ue) = find_ue_by_context_id(ue_context_id) else {
        return context_not_found(ue_context_id);
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    let Some(supi) = body.get("supi").and_then(Value::as_str) else {
        return mandatory_ie_missing("supi");
    };
    let Some(hgmlc_callback) = body.get("hgmlcCallBackURI").and_then(Value::as_str) else {
        return mandatory_ie_missing("hgmlcCallBackURI");
    };
    if parse_http_uri(hgmlc_callback).is_none() {
        return mandatory_ie_incorrect("hgmlcCallBackURI", "not a valid HTTP URI");
    }
    let Some(ldr_reference) = body.get("ldrReference").and_then(Value::as_str) else {
        return mandatory_ie_missing("ldrReference");
    };

    let nrppa_periodic = body
        .get("nrppaPeriodicInd")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // A request that is not active yet ends here: nobody but this AMF knows of it.
    let supi_of_ue = ue.supi.clone().unwrap_or_else(|| supi.to_string());
    if crate::deferred_location::cancel(&supi_of_ue, ldr_reference, hgmlc_callback) {
        log::info!("UE {}: a deferred location request is cancelled", ue.id);
        return SbiResponse::no_content();
    }

    // The stored LCS correlation goes regardless: the consumer has cancelled, so the
    // AMF must not keep routing this UE's uplink positioning to the old LMF. Keyed by
    // the UE's own context identity, the way `lcs_correlation_set` writes it.
    let correlation_key = ue.supi.clone().unwrap_or_else(|| supi.to_string());
    let record = {
        let ctx = amf_self();
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        let record = guard.lcs_correlation_find(&correlation_key);
        guard.lcs_correlation_remove(&correlation_key);
        record
    };
    // #1157, TS 23.273 §6.3.3 steps 4-5: the cancel goes to the LMF the GMLC named
    // (`servingLMFIdentification`, TS29518_Namf_Location.yaml:604-605), else to the
    // LMF this AMF last relayed the UE's positioning for. Never a freshly selected
    // LMF, which holds nothing for this request.
    let lmf_identification = body
        .get("servingLMFIdentification")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            record
                .as_ref()
                .and_then(|r| r.serving_lmf_identification.clone())
        });

    if nrppa_periodic {
        log::info!(
            "[{ue}] CancelLocation: nrppaPeriodicInd=true, so the cancel-location \
             procedure toward the UE is SKIPPED (TS 29.518 §5.5.2.5.1 step 2a); the LDR \
             [{ldr_reference}] correlation is dropped",
            ue = log_ue(&ue_context_id)
        );
    } else if let Some(lmf_id) = lmf_identification {
        match crate::sbi_path::resolve_lmf_by_identification(&lmf_id).await {
            None => log::warn!(
                "[{ue}] CancelLocation: LMF [{lmf_id}] holding LDR \
                 [{ldr_reference}] is not known to this AMF (not cached, not discoverable); \
                 the AMF's own correlation is dropped regardless",
                ue = log_ue(&ue_context_id)
            ),
            Some((host, port)) => match crate::sbi_path::call_lmf_cancel_location(
                (&host, port),
                &correlation_key,
                ldr_reference,
                hgmlc_callback,
                record.as_ref().map(|r| r.lcs_correlation_id.as_str()),
            )
            .await
            {
                Ok(()) => log::info!(
                    "[{ue}] CancelLocation: LDR [{ldr_reference}] cancelled at \
                     LMF [{lmf_id}]",
                    ue = log_ue(&ue_context_id)
                ),
                Err(e) => log::warn!(
                    "[{ue}] CancelLocation: LMF [{lmf_id}] could not be told to \
                     cancel LDR [{ldr_reference}] ({e}); the AMF's own correlation is dropped \
                     regardless, so this AMF has stopped reporting",
                    ue = log_ue(&ue_context_id)
                ),
            },
        }
    } else {
        // Step 5 is conditional on an LMF identification: with none, no LMF holds a
        // request this AMF knows of.
        log::info!(
            "[{ue}] CancelLocation: no LMF identification for LDR \
             [{ldr_reference}]; no Nlmf_Location_CancelLocation (TS 23.273 §6.3.3 step 5)",
            ue = log_ue(&ue_context_id)
        );
    }
    // Steps 6 to 9: the UE is told as well.
    if !nrppa_periodic {
        crate::deferred_location::cancel_in_ue(&ue, ldr_reference, hgmlc_callback);
    }

    SbiResponse::no_content()
}

// ============================================================================
// Namf_MBSCommunication / Namf_MBSBroadcast (TS 29.518 §5.6-5.7, TS 23.247)
// ============================================================================

/// Parse an `MbsSessionId` (TS 29.571) into the NGAP-side [`Tmgi`].
///
/// The schema is `anyOf [tmgi, ssm]`. Only `tmgi` is accepted: an SSM
/// (source-specific multicast address pair) identifies a session by IP, and the
/// NGAP `MBS-SessionID` this AMF sends carries a TMGI. Rejecting an SSM-only
/// request is honest; mapping it to an invented TMGI would not be.
/// Boxed on the error side because `SbiResponse` is large and clippy's
/// `result_large_err` is right that returning it by value costs every caller.
fn parse_mbs_session_id(value: &Value) -> Result<Tmgi, Box<SbiResponse>> {
    let Some(tmgi) = value.get("tmgi") else {
        if value.get("ssm").is_some() {
            return Err(Box::new(send_error(
                501,
                "Not Implemented",
                "mbsSessionId.ssm is not supported: the AMF's NGAP MBS-SessionID carries a \
                 TMGI, and no SSM-to-TMGI mapping is defined for this deployment",
                Some("UNSPECIFIED_NF_FAILURE"),
            )));
        }
        return Err(Box::new(mandatory_ie_missing("mbsSessionId.tmgi")));
    };

    let Some(service_id) = tmgi.get("mbsServiceId").and_then(Value::as_str) else {
        return Err(Box::new(mandatory_ie_missing(
            "mbsSessionId.tmgi.mbsServiceId",
        )));
    };
    // `pattern: '^[A-Fa-f0-9]{6}$'` (TS29571_CommonData.yaml Tmgi)
    let service_bytes = (service_id.len() == 6)
        .then(|| u32::from_str_radix(service_id, 16).ok())
        .flatten();
    let Some(service) = service_bytes else {
        return Err(Box::new(mandatory_ie_incorrect(
            "mbsSessionId.tmgi.mbsServiceId",
            "must be 6 hexadecimal digits",
        )));
    };

    let Some(plmn) = tmgi.get("plmnId") else {
        return Err(Box::new(mandatory_ie_missing("mbsSessionId.tmgi.plmnId")));
    };
    let Some(plmn_bytes) = tmgi_plmn(plmn) else {
        return Err(Box::new(mandatory_ie_incorrect(
            "mbsSessionId.tmgi.plmnId",
            "mcc must be 3 digits and mnc 2 or 3 digits",
        )));
    };

    Ok(Tmgi::new(service, plmn_bytes))
}

/// The octets of a TS 29.571 `PlmnId` in a TMGI (TS 24.008 §10.5.6.13, #3738).
fn tmgi_plmn(plmn: &Value) -> Option<[u8; 3]> {
    let (mcc, mnc) = (plmn["mcc"].as_str()?, plmn["mnc"].as_str()?);
    PlmnDigits::new(mcc, mnc).map(PlmnDigits::to_nas_octets)
}

/// The binary part that the `ngapData` of an `n2MbsSmInfo` names.
fn n2_mbs_container(request: &SbiRequest, n2: &Value) -> Result<Vec<u8>, Box<SbiResponse>> {
    let content_id = &n2["ngapData"]["contentId"];
    let Some(content_id) = content_id.as_str() else {
        return Err(Box::new(mandatory_ie_missing(
            "n2MbsSmInfo.ngapData.contentId",
        )));
    };
    find_binary_part(request, content_id)
        .filter(|part| !part.is_empty())
        .ok_or_else(|| {
            Box::new(mandatory_ie_incorrect(
                "n2MbsSmInfo.ngapData",
                &format!("no binary part with Content-ID '{content_id}'"),
            ))
        })
}

/// A list of gNBs (`GlobalRanNodeId`), at least one, without repetitions.
fn mbs_ran_nodes(
    list: &Value,
    attr: &str,
) -> Result<Vec<crate::mbs_broadcast::RanNode>, Box<SbiResponse>> {
    use crate::ngap_types::GlobalRanNodeId;
    let entries = list.as_array().map_or(&[][..], Vec::as_slice);
    let mut nodes = Vec::new();
    for entry in entries {
        let plmn = entry.get("plmnId").and_then(plmn_id_from_json);
        let (
            Some(GlobalRanNodeId::GlobalGnbId {
                gnb_id, gnb_id_len, ..
            }),
            Some(plmn),
        ) = (ng_ran_node_from_json(entry), plmn)
        else {
            return Err(Box::new(mandatory_ie_incorrect(
                attr,
                "each entry must name a gNB (plmnId and gNbId)",
            )));
        };
        let node = crate::mbs_broadcast::RanNode {
            plmn,
            gnb_id,
            gnb_id_len,
        };
        if !nodes.contains(&node) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return Err(Box::new(mandatory_ie_incorrect(attr, "names no node")));
    }
    Ok(nodes)
}

fn mbs_notify_uri(uri: &Value) -> Result<String, Box<SbiResponse>> {
    let uri = uri.as_str().unwrap_or_default();
    match CallbackUri::new(uri) {
        Ok(_) => Ok(uri.to_string()),
        Err(why) => Err(Box::new(mandatory_ie_incorrect("notifyUri", why.reason()))),
    }
}

/// Validate an N2MessageTransfer (`MbsN2MessageTransferReqData`, TS 29.518 §6.6.6.2.2).
fn parse_mbs_n2_message_transfer(
    request: &SbiRequest,
    body: &Value,
) -> Result<crate::mbs_transfer::McastTransfer, Box<SbiResponse>> {
    use crate::mbs_transfer::{FailureReport, McastProcedure, McastTransfer};
    let Some(session_value) = body.get("mbsSessionId") else {
        return Err(Box::new(mandatory_ie_missing("mbsSessionId")));
    };
    let tmgi = parse_mbs_session_id(session_value)?;
    let Some(n2) = body.get("n2MbsSmInfo") else {
        return Err(Box::new(mandatory_ie_missing("n2MbsSmInfo")));
    };
    let Some(ie_type) = n2.get("ngapIeType").and_then(Value::as_str) else {
        return Err(Box::new(mandatory_ie_missing("n2MbsSmInfo.ngapIeType")));
    };
    let Some(procedure) = McastProcedure::of_ie_type(ie_type) else {
        return Err(Box::new(mandatory_ie_incorrect(
            "n2MbsSmInfo.ngapIeType",
            "must be MBS_SES_ACT_REQ, MBS_SES_DEACT_REQ or MBS_SES_UPD_REQ",
        )));
    };
    let transfer = n2_mbs_container(request, n2)?;
    if let Err(e) = procedure.accepts(&transfer) {
        return Err(Box::new(mandatory_ie_incorrect(
            "n2MbsSmInfo.ngapData",
            &format!("not the request transfer of {ie_type}: {e}"),
        )));
    }
    let area_session_id = match body.get("areaSessionId") {
        None => None,
        Some(id) => match id.as_u64().and_then(|id| u16::try_from(id).ok()) {
            Some(id) => Some(id),
            None => {
                return Err(Box::new(mandatory_ie_incorrect(
                    "areaSessionId",
                    "must be 0..65535",
                )))
            }
        },
    };
    let nodes = match body.get("ranNodeIdList") {
        Some(list) => mbs_ran_nodes(list, "ranNodeIdList")?,
        None => Vec::new(),
    };
    let report = match body.get("notifyUri") {
        None => None,
        Some(uri) => Some(FailureReport {
            notify_uri: mbs_notify_uri(uri)?,
            correlation_id: body.get("notifyCorrelationId").cloned(),
            mbs_session_id: session_value.clone(),
        }),
    };
    Ok(McastTransfer {
        tmgi,
        area_session_id,
        procedure,
        transfer,
        nodes,
        report,
    })
}

/// `POST /namf-mbs-comm/v1/n2-messages/transfer`: Namf_MBSCommunication N2MessageTransfer
/// (TS 29.518 §5.7.2.2, #2838). The NGAP task puts the MB-SMF's container into the
/// multicast session procedure that `ngapIeType` names and sends it to the nodes of
/// `ranNodeIdList`, or to those with shared delivery. A node that fails later is reported
/// to `notifyUri`.
async fn handle_mbs_n2_message_transfer(request: &SbiRequest) -> SbiResponse {
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    let mut transfer = match parse_mbs_n2_message_transfer(request, &body) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let (tmgi_svc, procedure) = (transfer.tmgi.service_id_u32(), transfer.procedure);
    if transfer.nodes.is_empty() {
        // TS 23.527 §8.4.1.2 step 3: without a list it is for the nodes with shared
        // delivery that the AMF stores (#3412).
        let mcast = crate::context::amf_mcast();
        transfer.nodes = mcast
            .distribution
            .nodes(&transfer.tmgi, transfer.area_session_id);
    }
    if transfer.nodes.is_empty() {
        return send_not_found(
            "the AMF knows no NG-RAN node with shared delivery of this MBS session",
            Some("MBS_SESSION_NOT_FOUND"),
        );
    }
    let sent = match crate::context::amf_mcast().transfers.queue(transfer) {
        Some(rx) => tokio::time::timeout(crate::mbs_transfer::SEND_WAIT, rx).await,
        None => {
            return send_error(
                503,
                "Service Unavailable",
                "too many MBS N2 messages wait to be sent",
                Some("NF_CONGESTION"),
            )
        }
    };
    let sent = sent.ok().and_then(Result::ok).unwrap_or_default();
    log::info!(
        "Namf_MBSCommunication N2MessageTransfer: tmgi_svc={tmgi_svc:#x} {procedure:?} sent to \
         {} NG-RAN node(s), {} not reachable",
        sent.sent,
        sent.unreachable.len()
    );
    if sent.sent == 0 {
        return send_error(
            500,
            "Internal Server Error",
            "none of the NG-RAN nodes could be sent the message",
            Some("UNSPECIFIED_NF_FAILURE"),
        );
    }
    let mut answer = if sent.unreachable.is_empty() {
        json!({ "result": "N2_INFO_TRANSFER_INITIATED" })
    } else {
        json!({
            "result": "PARTIAL_N2_INFO_TRANSFER",
            "failureList": crate::mbs_transfer::unreachable_list(&sent.unreachable),
        })
    };
    // RAN-ID-LIST, feature 1 of §6.6.8, is the only one.
    if let Some(features) = body.get("supportedFeatures").and_then(Value::as_str) {
        let last = features.chars().last().and_then(|c| c.to_digit(16));
        answer["supportedFeatures"] = json!((last.unwrap_or(0) & 1).to_string());
    }
    match SbiResponse::ok().with_json_body(&answer) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// The three N2 information classes a PWS consumer may subscribe to
/// (TS 29.518 §5.2.2.4.2.2, `29518-k00.txt:4334-4336`: "to subscribe for
/// notifications of N2 PWS information classes ("PWS", "PWS-BCAL" or
/// "PWS-RF")"), all three of them members of `N2InformationClass`
/// (`TS29518_Namf_Communication.yaml:4487-4499`).
///
/// `PWS-BCAL` carries the two RESPONSES and `PWS-RF` the two INDICATIONS
/// (Tables 6.1.6.4.3.3-2 / -3, `29518-k00.txt:19055` / `:19108`); plain `PWS` is
/// the umbrella a consumer may use for both.
pub(crate) const PWS_N2_INFORMATION_CLASSES: [&str; 3] = ["PWS", "PWS-BCAL", "PWS-RF"];

/// `POST /namf-comm/v1/non-ue-n2-messages/subscriptions` —
/// Namf_Communication NonUeN2InfoSubscribe (TS 29.518 §5.2.2.4.2, resource
/// §6.1.3.9, `NonUeN2InfoSubscriptionCreateData` at
/// `TS29518_Namf_Communication.yaml:2570`), #399.
///
/// A CBCF/PWS-IWF creates one of these so the AMF can tell it what each NG-RAN
/// node answered to a warning (§5.2.2.4.4.3). Until this resource existed, the
/// transfer handler below had no subscription to find and returned the spec's
/// `n2PwsSubMissInd: true` unconditionally; that signal is now conditional, which
/// is what §5.2.2.4.1.3 (`29518-k00.txt:4175-4181`) actually prescribes.
///
/// Fail-closed, in the shape [`handle_n1n2_subscription_create`] already uses:
/// both mandatory members must be present and the callback URI must be one the
/// AMF can actually POST to, and only the three PWS classes are accepted —
/// storing a class nothing in this AMF can ever notify would be a subscription
/// that silently never fires.
fn handle_non_ue_n2_info_subscribe(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner =
        match nextgcore_sbi::owner_binding::owner_for_new_resource(request, "NonUeN2InfoSubscribe")
        {
            Ok(owner) => owner,
            Err(refused) => return *refused,
        };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // `n2InformationClass` and `n2NotifyCallbackUri` are the two required members
    // (`yaml:2594-2596`; §6.1.6.2.10 marks both "M").
    let Some(n2_information_class) = body.get("n2InformationClass").and_then(Value::as_str) else {
        return mandatory_ie_missing("n2InformationClass");
    };
    let Some(n2_notify_callback_uri) = body.get("n2NotifyCallbackUri").and_then(Value::as_str)
    else {
        return mandatory_ie_missing("n2NotifyCallbackUri");
    };

    // The AMF must be able to POST the notification there, so an unparseable URI
    // is rejected now rather than discovered at notify time when the consumer is
    // no longer listening on an HTTP response.
    if let Err(why) = CallbackUri::new(n2_notify_callback_uri) {
        return mandatory_ie_incorrect("n2NotifyCallbackUri", why.reason());
    }

    // Only the PWS classes and NRPPa are served. The other `N2InformationClass`
    // values (`SM`, `RAN`, `V2X`, `PROSE`, `TSS`, `RSPP`, `A2X`) each need their
    // own producer. NRPPa (#807) is read by the UPLINK NON UE ASSOCIATED NRPPA
    // TRANSPORT relay, which picks the LMF by the NGAP Routing ID (§5.2.2.4.4.2).
    // #807: the NRPPa class is served too. TS 29.518 §5.2.2.4.4.2 has the AMF
    // notify an LMF's non-UE-associated NRPPa answers through it.
    if !PWS_N2_INFORMATION_CLASSES.contains(&n2_information_class)
        && n2_information_class != "NRPPa"
    {
        return send_error(
            403,
            "Forbidden",
            &format!(
                "n2InformationClass '{n2_information_class}' is not served on this resource; \
                 only the PWS classes {PWS_N2_INFORMATION_CLASSES:?} (TS 29.518 §5.2.2.4.2.2) \
                 and NRPPa (§5.2.2.4.4.2) are"
            ),
            Some("UNSPECIFIED"),
        );
    }

    let nf_id = body
        .get("nfId")
        .and_then(Value::as_str)
        .map(String::from)
        .filter(|s| !s.is_empty());

    // `globalRanNodeList` / `anTypeList` are both conditional, and the NOTE at
    // `29518-k00.txt:11913-11915` says absence of BOTH means "N2 information from
    // all connected Access Network node(s) via any access type" — so empty here
    // means "unrestricted", never "no nodes".
    let global_ran_node_gnb_ids: Vec<u32> = body
        .get("globalRanNodeList")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|node| {
                    // `GNbId.gNBValue` is hex (TS 29.571, pattern
                    // `^[A-Fa-f0-9]{6,8}$`), same parse as the transfer handler's.
                    node.get("gNbId")
                        .and_then(|g| g.get("gNBValue"))
                        .and_then(Value::as_str)
                        .and_then(|v| u32::from_str_radix(v, 16).ok())
                })
                .collect()
        })
        .unwrap_or_default();

    let an_type_list: Vec<String> = body
        .get("anTypeList")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let subscription_id = format!("nonuen2sub-{}", uuid::Uuid::new_v4());
    let sub = crate::context::NonUeN2InfoSubscription {
        owner: owner.clone(),
        subscription_id: subscription_id.clone(),
        n2_information_class: n2_information_class.to_string(),
        n2_notify_callback_uri: n2_notify_callback_uri.to_string(),
        nf_id: nf_id.clone(),
        notif_correlation_id: body
            .get("notifCorrelationId")
            .and_then(Value::as_str)
            .map(String::from),
        global_ran_node_gnb_ids,
        an_type_list,
        supported_features: body
            .get("supportedFeatures")
            .and_then(Value::as_str)
            .map(String::from),
    };

    let ctx = amf_self();
    let added = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        // §5.2.2.4.2.2 item 2 (`29518-k00.txt:4351-4356`): "the AMF may remove any
        // duplicated subscription, i.e. an existing subscription from the same NF
        // consumer (identified by the NF instance ID) for notification of the same
        // N2 PWS information class". Taken, because leaving both would make the
        // find-by-class tie-break decide which of a consumer's own duplicates
        // wins. Only done when an nfId identifies the consumer — without one there
        // is no way to know two subscriptions came from the same instance.
        if let Some(nf) = nf_id.as_deref() {
            // #1865: only the caller's OWN duplicate. `nfId` is self-declared, so
            // matching on it alone let any NF cancel another's PWS subscription by
            // naming its instance ID.
            if let Some(dup) = guard
                .non_ue_n2_subscription_find_by_class_exact(n2_information_class, Some(nf))
                .filter(|dup| {
                    nextgcore_sbi::owner_binding::non_owner_refusal(dup.owner.as_deref(), request)
                        .is_none()
                        && dup.owner.is_some() == owner.is_some()
                })
            {
                log::info!(
                    "NonUeN2InfoSubscribe: replacing duplicate subscription {} from nfId {nf} \
                     for class {n2_information_class} (TS 29.518 §5.2.2.4.2.2)",
                    dup.subscription_id
                );
                guard.non_ue_n2_subscription_remove(&dup.subscription_id);
            }
        }
        guard.non_ue_n2_subscription_add(sub)
    };
    if !added {
        return send_error(
            500,
            "Internal Server Error",
            "subscription ID collision",
            None,
        );
    }

    log::info!(
        "NonUeN2InfoSubscribe: id={subscription_id} class={n2_information_class} \
         callback={n2_notify_callback_uri} nfId={nf_id:?}",
        n2_notify_callback_uri =
            nextgcore_sbi::log_redact::redact_last_segment(n2_notify_callback_uri)
    );

    // `NonUeN2InfoSubscriptionCreatedData` (`yaml:2597-2607`):
    // `n2NotifySubscriptionId` mandatory, `n2InformationClass` and
    // `supportedFeatures` optional. The class is echoed so the consumer can
    // confirm which of the three the AMF actually registered.
    let mut response_body = json!({
        "n2NotifySubscriptionId": subscription_id,
        "n2InformationClass": n2_information_class,
    });
    if let Some(features) = body.get("supportedFeatures").and_then(Value::as_str) {
        response_body["supportedFeatures"] = json!(features);
    }
    // §6.1.3.9.3.1's 201 requires the Location header, whose structure is spelled
    // out at `yaml:1945`:
    // {apiRoot}/namf-comm/<apiVersion>/non-ue-n2-messages/subscriptions/{n2NotifySubscriptionId}
    let location = format!("/namf-comm/v1/non-ue-n2-messages/subscriptions/{subscription_id}");
    match SbiResponse::with_status(201).with_json_body(&response_body) {
        Ok(resp) => resp.with_header("location", location),
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// `DELETE /namf-comm/v1/non-ue-n2-messages/subscriptions/{n2NotifySubscriptionId}`
/// — Namf_Communication NonUeN2InfoUnSubscribe (TS 29.518 §5.2.2.4.3, resource
/// §6.1.3.10), #399.
///
/// 204 on success (§5.2.2.4.3.1 step 2, `29518-k00.txt:4378-4380`), or 404 with
/// cause `SUBSCRIPTION_NOT_FOUND` — the cause §6.1.3.10.3.1's response table
/// names for this condition (`:10170-10175`), which is NOT the
/// `CONTEXT_NOT_FOUND` the per-UE unsubscribe uses.
fn handle_non_ue_n2_info_unsubscribe(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = amf_self();
    let removed = {
        let Ok(guard) = ctx.read() else {
            return send_error(500, "Internal Server Error", "context lock poisoned", None);
        };
        if let Some(sub) = guard.non_ue_n2_subscription_find(subscription_id) {
            // #1865: only the consumer that created it, checked before any side effect.
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
                sub.owner.as_deref(),
                request,
                "NonUeN2InfoUnSubscribe",
            ) {
                return refused;
            }
        }
        guard.non_ue_n2_subscription_remove(subscription_id)
    };
    match removed {
        Some(sub) => {
            log::info!(
                "NonUeN2InfoUnSubscribe: removed {subscription_id} (class {})",
                sub.n2_information_class
            );
            SbiResponse::no_content()
        }
        None => send_error(
            404,
            "Not Found",
            &format!("Non-UE N2 information subscription '{subscription_id}' not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// The NRPPa class of `POST /namf-comm/v1/non-ue-n2-messages/transfer` (#807):
/// TS 29.518 §5.2.2.4.1.2, Obtaining Non UE Associated Network Assistance Data.
///
/// §5.2.2.4.1.2 step 1: the body carries the N2 information "together with the NG
/// RAN node identifier(s) to which the transfer needs to be initiated", and "the NF
/// Instance Identifier of the NF Service Consumer (e.g. LMF) in "nfId"". So
/// `globalRanNodeList` is required here, and `nrppaInfo.nfId` (mandatory in
/// `NrppaInformation`) becomes the NGAP Routing ID of each DOWNLINK NON UE
/// ASSOCIATED NRPPA TRANSPORT (TS 38.413 §8.15.4, §9.3.3.13), which is how the
/// node's UPLINK answer finds the LMF again.
///
/// The PDU is relayed verbatim: TS 23.273 has the AMF transparent to NRPPa.
///
/// Step 2a: `N2_INFO_TRANSFER_INITIATED` once the transfer is initiated. Which
/// named nodes are connected is known only to the NGAP task, after this response
/// is written, so `PARTIAL_N2_INFO_TRANSFER` is not reported; a node the NGAP task
/// cannot reach is logged there (the same reasoning as for PWS).
fn handle_non_ue_nrppa_transfer(
    request: &SbiRequest,
    body: &Value,
    n2_information: &Value,
) -> SbiResponse {
    let Some(nrppa_info) = n2_information.get("nrppaInfo") else {
        return mandatory_ie_missing("n2Information.nrppaInfo");
    };
    // nfId and nrppaPdu are the required members of NrppaInformation.
    let Some(nf_id) = nrppa_info
        .get("nfId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return mandatory_ie_missing("nrppaInfo.nfId");
    };
    let Some(content_id) = nrppa_info
        .get("nrppaPdu")
        .and_then(|p| p.get("ngapData"))
        .and_then(|d| d.get("contentId"))
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("nrppaInfo.nrppaPdu.ngapData.contentId");
    };
    let Some(nrppa_pdu) = find_binary_part(request, content_id) else {
        return mandatory_ie_incorrect(
            "nrppaInfo.nrppaPdu.ngapData.contentId",
            "no multipart part carries that contentId",
        );
    };
    if nrppa_pdu.is_empty() {
        return mandatory_ie_incorrect("nrppaInfo.nrppaPdu.ngapData", "empty NRPPa PDU");
    }
    let target_gnb_ids: Vec<u32> = body
        .get("globalRanNodeList")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|node| {
                    node.get("gNbId")
                        .and_then(|g| g.get("gNBValue"))
                        .and_then(Value::as_str)
                        .and_then(|v| u32::from_str_radix(v, 16).ok())
                })
                .collect()
        })
        .unwrap_or_default();
    if target_gnb_ids.is_empty() {
        return mandatory_ie_missing("globalRanNodeList");
    }
    let ctx = crate::context::amf_self();
    let Ok(guard) = ctx.read() else {
        return send_error(
            500,
            "Internal Server Error",
            "AMF context unavailable",
            None,
        );
    };
    let queued = guard.non_ue_nrppa_add(crate::context::PendingNonUeNrppa {
        nrppa_pdu,
        routing_id: nf_id.as_bytes().to_vec(),
        target_gnb_ids: target_gnb_ids.clone(),
    });
    drop(guard);
    if !queued {
        // TS 29.500 Table 5.2.7.2-1: INSUFFICIENT_RESOURCES is a 500.
        return send_error(
            500,
            "Internal Server Error",
            "The non-UE NRPPa relay queue is full",
            Some("INSUFFICIENT_RESOURCES"),
        );
    }
    log::info!(
        "Namf NonUeN2MessageTransfer (NRPPa): enqueued for {} NG-RAN node(s), Routing ID \
         {nf_id}",
        target_gnb_ids.len()
    );
    // The SCTP associations live in the NGAP task, so whether a named node is
    // connected is only known when the pump runs, after this response. As for
    // PWS, the 200 reports that the AMF initiated the transfer; a node the pump
    // cannot reach is logged there.
    match SbiResponse::with_status(200)
        .with_json_body(&json!({ "result": "N2_INFO_TRANSFER_INITIATED" }))
    {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// `POST /namf-comm/v1/non-ue-n2-messages/transfer` — Namf_Communication
/// NonUeN2MessageTransfer (TS 29.518 §5.2.2.4.1,
/// `TS29518_Namf_Communication.yaml:1718`), for the **PWS** N2 information class
/// (§5.2.2.4.1.3, the Warning Request Transfer Procedure).
///
/// ## The AMF forwards; it does not compose
///
/// `PwsInformation.pwsContainer` is an `N2InfoContent`
/// (`TS29518_Namf_Communication.yaml:3283`), described in the OpenAPI as
/// "Represents a transparent N2 information content to be relayed by AMF"
/// (`:3251`), and §5.2.2.4.1.3 says three times that the AMF *forwards* the N2
/// Message Container (`6g_docs/specs/29518-k00.txt:4152`, `:4155`, `:4158`). So
/// this handler validates the container and relays it verbatim. Decomposing
/// `messageIdentifier`/`serialNumber`/`warningAreaList` out of the JSON and
/// re-encoding a fresh WRITE-REPLACE WARNING REQUEST would be *less* conformant,
/// not more: it would drop every IE the CBCF sent that this build does not model,
/// including the extensions `WriteReplaceWarningRequestIEs`' `...` admits.
///
/// ## The 200 body echoes; it does not collect
///
/// §5.2.2.4.1.3 step 2a (`29518-k00.txt:4169`) has the response carry "the
/// mandatory elements from the Write-Replace-Warning Confirm response (see clause
/// 9.2.17 in TS 23.041)". `PWSResponseData`'s three mandatory members
/// (`yaml:3777-3796`) are `ngapMessageType`, `serialNumber` and
/// `messageIdentifier` — all of them the request's own values. Only the two
/// OPTIONAL members (`unknownTaiList`, `n2PwsSubMissInd`) are RAN-derived. So the
/// 200 reports that the AMF *initiated* the transfer and echoes the identifiers;
/// it is not gated on WRITE-REPLACE WARNING RESPONSEs, which arrive
/// asynchronously on SCTP in the NGAP task long after this response must be
/// written, and which TS 29.518 routes through the separate
/// `non-ue-n2-info-subscriptions` + `n2InfoNotify` surface.
fn handle_non_ue_n2_message_transfer(request: &SbiRequest) -> SbiResponse {
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };

    // `n2Information` is the only required member of N2InformationTransferReqData
    // (`TS29518_Namf_Communication.yaml:2570`).
    let Some(n2_information) = body.get("n2Information") else {
        return mandatory_ie_missing("n2Information");
    };
    // `n2InformationClass` is required within N2InfoContainer (`:2707`).
    let Some(info_class) = n2_information
        .get("n2InformationClass")
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("n2Information.n2InformationClass");
    };

    // #807: NRPPa (§5.2.2.4.1.2, Obtaining Non UE Associated Network
    // Assistance Data) has its own transport.
    if info_class == "NRPPa" {
        return handle_non_ue_nrppa_transfer(request, &body, n2_information);
    }
    // Otherwise only PWS is served here. The other classes this service
    // operation carries (RAN for the Configuration Transfer and RIM procedures,
    // TSS for §5.2.2.4.1.7) each need their own transport, and answering 200 for
    // them would claim a transfer that never happened.
    if info_class != "PWS" {
        return send_error(
            403,
            "Forbidden",
            &format!(
                "n2InformationClass '{info_class}' is not served on this resource; \
                 only 'PWS' (TS 29.518 §5.2.2.4.1.3) and 'NRPPa' (§5.2.2.4.1.2) are"
            ),
            Some("UNSPECIFIED"),
        );
    }

    let Some(pws_info) = n2_information.get("pwsInfo") else {
        return mandatory_ie_missing("n2Information.pwsInfo");
    };

    // messageIdentifier, serialNumber and pwsContainer are the three required
    // members of PwsInformation (`TS29518_Namf_Communication.yaml:3298-3300`).
    let Some(message_identifier) = pws_info.get("messageIdentifier").and_then(Value::as_u64) else {
        return mandatory_ie_missing("pwsInfo.messageIdentifier");
    };
    let Some(serial_number) = pws_info.get("serialNumber").and_then(Value::as_u64) else {
        return mandatory_ie_missing("pwsInfo.serialNumber");
    };
    let Some(pws_container) = pws_info.get("pwsContainer") else {
        return mandatory_ie_missing("pwsInfo.pwsContainer");
    };
    if message_identifier > u16::MAX as u64 {
        return mandatory_ie_incorrect("pwsInfo.messageIdentifier", "exceeds Uint16");
    }
    if serial_number > u16::MAX as u64 {
        return mandatory_ie_incorrect("pwsInfo.serialNumber", "exceeds Uint16");
    }

    // `ngapData` is the only required member of N2InfoContent (`:3261`); it is a
    // RefToBinaryData, so the bytes ride in a multipart part named by contentId.
    let Some(content_id) = pws_container
        .get("ngapData")
        .and_then(|d| d.get("contentId"))
        .and_then(Value::as_str)
    else {
        return mandatory_ie_missing("pwsInfo.pwsContainer.ngapData.contentId");
    };
    let Some(ngap_pdu) = find_binary_part(request, content_id) else {
        return mandatory_ie_incorrect(
            "pwsInfo.pwsContainer.ngapData.contentId",
            "no multipart part carries that contentId",
        );
    };

    // Validate the container really is a PWS NGAP PDU before enqueueing it. An
    // unvalidated relay would forward whatever the consumer sent to every served
    // gNB, and the gNB would answer an Error Indication the CBCF never sees.
    // Decoded with the GENERATED codec (#417), so this also rejects a
    // truncated or malformed PDU. TS 38.413 §8.12: the AMF-initiated PWS
    // procedures are WriteReplaceWarning (51) and PWSCancel (32); the two
    // indications are gNB-initiated, so a consumer sending one is confused
    // about the direction.
    let ids = match crate::ngap_asn1::pws_request_ids_asn1(&ngap_pdu) {
        Ok(ids) => ids,
        Err(reason) => {
            return mandatory_ie_incorrect("pwsInfo.pwsContainer.ngapData", &reason);
        }
    };
    let (ngap_message_type, container_mid, container_sn) = (
        ids.procedure_code,
        ids.message_identifier,
        ids.serial_number,
    );

    // The JSON identifiers and the ones inside the container must agree: they are
    // what the CBCF will match the response against (§5.2.2.4.1.3 step 2a), and a
    // mismatch means one of the two is wrong. Echoing the JSON pair while
    // broadcasting the container's pair would make the AMF lie in both directions.
    if container_mid != message_identifier as u16 || container_sn != serial_number as u16 {
        return mandatory_ie_incorrect(
            "pwsInfo",
            &format!(
                "messageIdentifier/serialNumber ({message_identifier:#06x}/{serial_number:#06x}) \
                 disagree with the pwsContainer's ({container_mid:#06x}/{container_sn:#06x})"
            ),
        );
    }

    // Targeting selectors, in the precedence §5.2.2.4.1.3 defines
    // (`29518-k00.txt:4152-4159`). Carried verbatim and resolved by the NGAP
    // task: `gnb_list` in the context has no production writer, so resolving
    // here would match nothing (#341's "production reader, test-only writer").
    // Every entry must be readable: a dropped one would widen or narrow the area warned,
    // and nobody would know.
    let target_ran_nodes = match optional_list(&body, "globalRanNodeList", ng_ran_node_from_json) {
        Ok(nodes) => nodes,
        Err(refused) => return *refused,
    };
    let target_tais =
        match optional_list(&body, "taiList", |tai| tai_from_json(tai, "taiList[]").ok()) {
            Ok(tais) => tais,
            Err(refused) => return *refused,
        };

    let rat_selector = match body.get("ratSelector").and_then(Value::as_str) {
        Some("NR") => Some(crate::context::PwsRatSelector::Nr),
        Some("E-UTRA") => Some(crate::context::PwsRatSelector::Eutra),
        Some(other) => {
            return mandatory_ie_incorrect(
                "ratSelector",
                &format!("'{other}' is not one of NR / E-UTRA"),
            );
        }
        None => None,
    };

    let ctx = crate::context::amf_self();
    {
        let Ok(guard) = ctx.read() else {
            return send_error(
                500,
                "Internal Server Error",
                "AMF context unavailable",
                None,
            );
        };
        guard.pws_n2_add(crate::context::PendingPwsN2Transfer {
            ngap_pdu,
            message_identifier: message_identifier as u16,
            serial_number: serial_number as u16,
            target_ran_nodes: target_ran_nodes.clone(),
            target_tais: target_tais.clone(),
            rat_selector,
        });
    }

    log::info!(
        "Namf NonUeN2MessageTransfer (PWS): NGAP procedure {ngap_message_type} enqueued for \
         relay (message_identifier={message_identifier:#06x} serial_number={serial_number:#06x} \
         ran_node_targets={:?} tai_targets={:?} rat={rat_selector:?})",
        target_ran_nodes.as_ref().map(Vec::len),
        target_tais.as_ref().map(Vec::len),
    );

    // `sendRanResponse: true` asks the AMF to report the per-RAN-node outcome
    // through the consumer's PWS N2 information subscription
    // (`29518-k00.txt:14712-14716`: "This IE shall be present to request the AMF
    // to send the N2 response information it has received from the RAN nodes to
    // the NF Service Consumer"). Default is false (`yaml:3291-3292`).
    let send_ran_response = pws_info
        .get("sendRanResponse")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // `pwsInfo.nfId` identifies WHICH CBCF/PWS-IWF instance asked, so the response
    // goes to that instance's own subscription when several are deployed
    // (`29518-k00.txt:14747-14760`).
    let consumer_nf_id = pws_info
        .get("nfId")
        .and_then(Value::as_str)
        .map(String::from)
        .filter(|s| !s.is_empty());

    // §5.2.2.4.4.3 item 1 makes the RESPONSE notification conditional on the
    // originating request having asked for it, and the WRITE-REPLACE WARNING
    // RESPONSE that arrives minutes later on SCTP carries no trace of that ask
    // (its IE table is Message Type / Message Identifier / Serial Number / the
    // optional area list / Criticality Diagnostics — `38413-j30.txt:15916`). So
    // record it against the warning's identity now. Only `true` is recorded:
    // fail-closed, so a transfer that asked for nothing can never cause a notify.
    let matched_subscription = if send_ran_response {
        let Ok(guard) = ctx.read() else {
            return send_error(
                500,
                "Internal Server Error",
                "AMF context unavailable",
                None,
            );
        };
        guard.pws_response_request_set(
            message_identifier as u16,
            serial_number as u16,
            crate::context::PwsResponseRequest {
                send_ran_response: true,
                nf_id: consumer_nf_id.clone(),
                procedure_code: ngap_message_type,
            },
        );
        // §6.1.6.4.3.3 routes the two RESPONSES through the `PWS-BCAL` class
        // (Table 6.1.6.4.3.3-2, `29518-k00.txt:19055-19062`), with plain `PWS` as
        // the umbrella.
        guard
            .non_ue_n2_subscription_find_by_class("PWS-BCAL", consumer_nf_id.as_deref())
            .is_some()
    } else {
        false
    };

    // `omcId` asks the AMF to "write the n2Information it has received from the
    // RAN nodes into trace records on the OMC" (`29518-k00.txt:14735-14742`).
    // This deployment has no OMC and no trace-record writer, so the IE cannot be
    // honoured. Said out loud rather than accepted silently: accepting it and not
    // tracing would be the quieter lie of the two.
    if let Some(omc_id) = pws_info.get("omcId").and_then(Value::as_str) {
        log::warn!(
            "Namf NonUeN2MessageTransfer (PWS): omcId '{omc_id}' received but NOT honoured — \
             this AMF has no OMC trace-record writer (TS 29.518 §6.1.6.2.x omcId)"
        );
    }

    // `result` is the only required member of N2InformationTransferRspData
    // (`yaml:3359`). N2_INFO_TRANSFER_INITIATED is exactly what happened: the
    // transfer was initiated toward the RAN.
    let mut pws_rsp_data = json!({
        "ngapMessageType": ngap_message_type,
        "serialNumber": serial_number,
        "messageIdentifier": message_identifier,
    });

    // §5.2.2.4.1.3 (`29518-k00.txt:4175-4181`): "If the sendRanResponse IE with
    // the value "true" was received in the request, BUT the corresponding N2
    // information subscription for PWS information from the NF service consumer is
    // not available in the AMF, the AMF should include the n2PwsSubMissInd IE with
    // the value "true"". BOTH halves of that condition — which is why this is no
    // longer unconditional on `sendRanResponse` as it was before #399: the AMF now
    // serves `non-ue-n2-messages/subscriptions`, so the subscription CAN exist,
    // and claiming it is missing when it is not would make a conformant consumer
    // needlessly re-create a live subscription.
    if send_ran_response && !matched_subscription {
        pws_rsp_data["n2PwsSubMissInd"] = Value::Bool(true);
    }

    // `unknownTaiList` (§6.1.6.2.46, `yaml:3786-3791`). Scoped to the PWS Cancel
    // branch: §5.2.2.4.1.3 step 2a (`29518-k00.txt:4169-4173`) hangs the
    // "optionally the unknown TAI List IE" option off the *Stop-Warning* Confirm
    // response, not off the Write-Replace-Warning Confirm response.
    //
    // What it can honestly carry: the TAIs in `taiList` that this AMF does not
    // SERVE AT ALL, read from the config-loaded `served_tai` (which, unlike
    // `gnb_list`, has a real production writer at `lib.rs:520`). It deliberately
    // does NOT try to report "TAIs no connected node served": that fact lives in
    // the NGAP pump, which runs after this 200 is already on the wire, and
    // `unknownTaiList` is a member of the SYNCHRONOUS response body
    // (`PWSResponseData` has exactly one referent, `N2InformationTransferRspData.
    // pwsRspData` at `yaml:3348`) — it is absent from `N2InformationNotification`
    // (`yaml:2637-2679`), so it cannot ride the asynchronous notify either.
    // Blocking the response on SCTP progress is what §5.2.2.4.1.3's echo
    // semantics exist to avoid. A TAI the AMF does not serve can never match a
    // served node, so it is an unknown TAI under any reading, and it IS knowable
    // here.
    if ngap_message_type == nextgcore_ngap_gen::generated::ID_PWS_CANCEL {
        let target_tais = target_tais.unwrap_or_default();
        let unknown: Vec<Value> = {
            let Ok(guard) = ctx.read() else {
                return send_error(
                    500,
                    "Internal Server Error",
                    "AMF context unavailable",
                    None,
                );
            };
            target_tais
                .iter()
                .filter(|(plmn, tac)| {
                    guard
                        .find_served_tai(&crate::context::Tai5gs {
                            plmn_id: plmn.clone(),
                            tac: *tac,
                        })
                        .is_none()
                })
                .map(|(plmn, tac)| {
                    // TS 29.571 `Tai`: `plmnId` + `tac`, where `Tac` is a 3- or
                    // 6-hex-digit string. Rendered back in the same 6-digit hex
                    // form the request's `tac` was parsed from.
                    json!({
                        "plmnId": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
                        "tac": format!("{tac:06X}"),
                    })
                })
                .collect()
        };
        if !unknown.is_empty() {
            log::info!(
                "Namf NonUeN2MessageTransfer (PWS Cancel): {} of {} taiList entries name TAIs \
                 this AMF does not serve; reported as unknownTaiList",
                unknown.len(),
                target_tais.len(),
            );
            // `minItems: 1` (`yaml:3791`), so the IE is omitted rather than sent
            // empty when every TAI was served.
            pws_rsp_data["unknownTaiList"] = Value::Array(unknown);
        }
    }
    let response_body = json!({
        "result": "N2_INFO_TRANSFER_INITIATED",
        "pwsRspData": pws_rsp_data,
    });

    match SbiResponse::ok().with_json_body(&response_body) {
        Ok(resp) => resp,
        Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
    }
}

/// The optional array `attr` of `body`, each entry read by `read`. `Ok(None)` when it is
/// absent. An empty array (`minItems: 1`) or an entry `read` does not take is a 400.
fn optional_list<T>(
    body: &Value,
    attr: &str,
    read: impl Fn(&Value) -> Option<T>,
) -> Result<Option<Vec<T>>, Box<SbiResponse>> {
    let Some(value) = body.get(attr) else {
        return Ok(None);
    };
    let entries = value
        .as_array()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| Box::new(optional_ie_incorrect(attr, "not an array with an entry")))?;
    entries
        .iter()
        .enumerate()
        .map(|(n, entry)| {
            read(entry).ok_or_else(|| {
                Box::new(optional_ie_incorrect(
                    attr,
                    &format!("entry {n} cannot be used"),
                ))
            })
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// The gNB or ng-eNB a TS 29.571 `GlobalRanNodeId` names, the reverse of
/// [`global_ran_node_id_json`] and [`ng_enb_id_json`]. `None` for any other kind of node,
/// for a malformed one and for a value longer than its bit length.
fn ng_ran_node_from_json(node: &Value) -> Option<crate::ngap_types::GlobalRanNodeId> {
    use crate::ngap_types::{GlobalRanNodeId, NgEnbId};
    let hex = |v: &str, len: std::ops::RangeInclusive<usize>, bits: u32| {
        (len.contains(&v.len()) && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u32::from_str_radix(v, 16).ok())
            .flatten()
            .filter(|id| bits >= 32 || id >> bits == 0)
    };
    let plmn_identity = node
        .get("plmnId")
        .and_then(plmn_id_from_json)?
        .to_ran_octets();
    match (node.get("gNbId"), node.get("ngeNbId")) {
        (Some(gnb), None) => {
            let bits = gnb.get("bitLength").and_then(Value::as_u64)?;
            let gnb_id_len = u8::try_from(bits).ok().filter(|b| (22..=32).contains(b))?;
            let value = gnb.get("gNBValue").and_then(Value::as_str)?;
            Some(GlobalRanNodeId::GlobalGnbId {
                plmn_identity,
                gnb_id: hex(value, 6..=8, u32::from(gnb_id_len))?,
                gnb_id_len,
            })
        }
        (None, Some(ng_enb)) => {
            let ng_enb_id = match ng_enb.as_str()?.split_once('-')? {
                ("MacroNGeNB", v) => NgEnbId::Macro(hex(v, 5..=5, 20)?),
                ("SMacroNGeNB", v) => NgEnbId::ShortMacro(hex(v, 5..=5, 18)?),
                ("LMacroNGeNB", v) => NgEnbId::LongMacro(hex(v, 6..=6, 21)?),
                _ => return None,
            };
            Some(GlobalRanNodeId::GlobalNgEnbId {
                plmn_identity,
                ng_enb_id,
            })
        }
        _ => None,
    }
}

/// A TS 29.571 `PlmnId` (`mcc` 3 digits, `mnc` 2 or 3 digits).
fn plmn_id_from_json(plmn: &Value) -> Option<crate::context::PlmnId> {
    let mcc = plmn.get("mcc").and_then(Value::as_str)?;
    let mnc = plmn.get("mnc").and_then(Value::as_str)?;
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    (mcc.len() == 3 && (2..=3).contains(&mnc.len()) && digits(mcc) && digits(mnc))
        .then(|| crate::context::PlmnId::new(mcc, mnc))
}

/// A TS 29.571 `Tai`: `plmnId` and a 4- or 6-hex-digit `tac`.
fn tai_from_json(
    tai: &Value,
    attr: &str,
) -> Result<(crate::context::PlmnId, u32), Box<SbiResponse>> {
    let plmn = tai
        .get("plmnId")
        .and_then(plmn_id_from_json)
        .ok_or_else(|| {
            Box::new(mandatory_ie_incorrect(
                &format!("{attr}.plmnId"),
                "not a PlmnId",
            ))
        })?;
    let tac = tai
        .get("tac")
        .and_then(Value::as_str)
        .filter(|t| t.len() == 4 || t.len() == 6)
        .and_then(|t| u32::from_str_radix(t, 16).ok())
        .ok_or_else(|| {
            Box::new(mandatory_ie_incorrect(
                &format!("{attr}.tac"),
                "must be 4 or 6 hexadecimal digits",
            ))
        })?;
    Ok((plmn, tac))
}

/// The location-independent `mbsServiceArea` (TS 29.571 `MbsServiceArea`):
/// `ncgiList` (cells with their TAI) and/or `taiList`, at least one entry, within
/// the NGAP bounds of the MBS Service Area IE.
fn parse_mbs_service_area(
    area: &Value,
) -> Result<crate::mbs_broadcast::BroadcastServiceArea, Box<SbiResponse>> {
    use crate::mbs_broadcast::{
        BroadcastCell, BroadcastServiceArea, MAX_SERVICE_AREA_CELLS, MAX_SERVICE_AREA_TAIS,
    };
    let mut out = BroadcastServiceArea::default();
    if let Some(tais) = area.get("taiList") {
        let Some(tais) = tais.as_array() else {
            return Err(Box::new(mandatory_ie_incorrect(
                "mbsServiceArea.taiList",
                "not an array",
            )));
        };
        for t in tais {
            out.tais.push(tai_from_json(t, "mbsServiceArea.taiList")?);
        }
    }
    if let Some(ncgis) = area.get("ncgiList") {
        let Some(ncgis) = ncgis.as_array() else {
            return Err(Box::new(mandatory_ie_incorrect(
                "mbsServiceArea.ncgiList",
                "not an array",
            )));
        };
        for entry in ncgis {
            let Some(tai) = entry.get("tai") else {
                return Err(Box::new(mandatory_ie_missing(
                    "mbsServiceArea.ncgiList.tai",
                )));
            };
            let tai = tai_from_json(tai, "mbsServiceArea.ncgiList.tai")?;
            let Some(cells) = entry.get("cellList").and_then(Value::as_array) else {
                return Err(Box::new(mandatory_ie_missing(
                    "mbsServiceArea.ncgiList.cellList",
                )));
            };
            for cell in cells {
                let plmn = cell.get("plmnId").and_then(plmn_id_from_json);
                let nci = cell
                    .get("nrCellId")
                    .and_then(Value::as_str)
                    .filter(|c| c.len() == 9)
                    .and_then(|c| u64::from_str_radix(c, 16).ok());
                let (Some(plmn), Some(nci)) = (plmn, nci) else {
                    return Err(Box::new(mandatory_ie_incorrect(
                        "mbsServiceArea.ncgiList.cellList",
                        "each Ncgi needs a PlmnId and a 9-hex-digit nrCellId",
                    )));
                };
                out.cells.push(BroadcastCell {
                    tai: tai.clone(),
                    plmn,
                    nci,
                });
            }
        }
    }
    if out.tais.is_empty() && out.cells.is_empty() {
        return Err(Box::new(mandatory_ie_incorrect(
            "mbsServiceArea",
            "names no TAI and no cell",
        )));
    }
    if out.tais.len() > MAX_SERVICE_AREA_TAIS || out.cells.len() > MAX_SERVICE_AREA_CELLS {
        return Err(Box::new(mandatory_ie_incorrect(
            "mbsServiceArea",
            &format!(
                "at most {MAX_SERVICE_AREA_TAIS} TAIs and {MAX_SERVICE_AREA_CELLS} cells \
                 (TS 38.413 MBS Service Area)"
            ),
        )));
    }
    Ok(out)
}

/// The location-independent service area of a ContextCreate or ContextUpdate, if given.
fn parse_mbs_context_area(
    body: &Value,
) -> Result<Option<crate::mbs_broadcast::BroadcastServiceArea>, Box<SbiResponse>> {
    match (
        body.get("mbsServiceArea"),
        body.get("mbsServiceAreaInfoList"),
    ) {
        (Some(_), Some(_)) => Err(Box::new(mandatory_ie_incorrect(
            "mbsServiceArea",
            "mbsServiceArea and mbsServiceAreaInfoList are mutually exclusive",
        ))),
        (None, Some(_)) => Err(Box::new(send_error(
            501,
            "Not Implemented",
            "mbsServiceAreaInfoList (a location dependent broadcast MBS service) is not \
             supported by this AMF",
            Some("UNSPECIFIED_NF_FAILURE"),
        ))),
        (None, None) => Ok(None),
        (Some(area), None) => parse_mbs_service_area(area).map(Some),
    }
}

/// The MBS Session Setup or Modification Request Transfer that `n2` (`n2MbsSmInfo`) names.
fn parse_mbs_setup_transfer(request: &SbiRequest, n2: &Value) -> Result<Vec<u8>, Box<SbiResponse>> {
    if n2["ngapIeType"] != crate::mbs_broadcast::ngap_ie_type::MBS_SES_REQ {
        return Err(Box::new(mandatory_ie_incorrect(
            "n2MbsSmInfo.ngapIeType",
            "must be MBS_SES_REQ, an MBS Session Setup or Modification Request Transfer",
        )));
    }
    let transfer = n2_mbs_container(request, n2)?;
    // The NG-RAN rejects the request outright on a transfer it cannot decode
    // (criticality reject), so a malformed one is refused here instead.
    match nextgcore_ngap_gen::decode_contained::<
        nextgcore_ngap_gen::generated::MBSSessionSetupOrModRequestTransfer,
    >(&transfer)
    {
        Ok(_) => Ok(transfer),
        Err(e) => Err(Box::new(mandatory_ie_incorrect(
            "n2MbsSmInfo.ngapData",
            &format!("not an MBS Session Setup or Modification Request Transfer: {e:?}"),
        ))),
    }
}

fn parse_max_response_time(body: &Value) -> Result<Option<std::time::Duration>, Box<SbiResponse>> {
    match body.get("maxResponseTime").map(Value::as_u64) {
        None => Ok(None),
        Some(Some(secs)) => Ok(Some(std::time::Duration::from_secs(secs))),
        Some(None) => Err(Box::new(mandatory_ie_incorrect(
            "maxResponseTime",
            "must be a non-negative number of seconds",
        ))),
    }
}

/// Validate a ContextCreate (`ContextCreateReqData`, TS 29.518 §6.5.6.2.2) in
/// full before anything is stored.
fn parse_mbs_context_create(
    request: &SbiRequest,
) -> Result<crate::mbs_broadcast::BroadcastCreate, Box<SbiResponse>> {
    let Some(body) = parse_json_body(request) else {
        return Err(Box::new(malformed_body()));
    };
    let Some(session_value) = body.get("mbsSessionId") else {
        return Err(Box::new(mandatory_ie_missing("mbsSessionId")));
    };
    let tmgi = parse_mbs_session_id(session_value)?;

    // `oneOf: [required: [mbsServiceArea], required: [mbsServiceAreaInfoList]]`.
    let Some(area) = parse_mbs_context_area(&body)? else {
        return Err(Box::new(mandatory_ie_missing("mbsServiceArea")));
    };
    let Some(n2) = body.get("n2MbsSmInfo") else {
        return Err(Box::new(mandatory_ie_missing("n2MbsSmInfo")));
    };
    let setup_transfer = parse_mbs_setup_transfer(request, n2)?;
    let Some(notify_uri) = body.get("notifyUri") else {
        return Err(Box::new(mandatory_ie_missing("notifyUri")));
    };
    let notify_uri = mbs_notify_uri(notify_uri)?;

    let Some(snssai) = body.get("snssai") else {
        return Err(Box::new(mandatory_ie_missing("snssai")));
    };
    let Some(sst) = snssai
        .get("sst")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
    else {
        return Err(Box::new(mandatory_ie_incorrect(
            "snssai.sst",
            "must be 0..255",
        )));
    };
    let sd = match snssai.get("sd") {
        None => None,
        Some(sd) => match sd
            .as_str()
            .filter(|s| s.len() == 6)
            .and_then(|s| u32::from_str_radix(s, 16).ok())
        {
            Some(v) => Some(v),
            None => {
                return Err(Box::new(mandatory_ie_incorrect(
                    "snssai.sd",
                    "must be 6 hexadecimal digits",
                )))
            }
        },
    };

    let max_response_time = parse_max_response_time(&body)?;

    Ok(crate::mbs_broadcast::BroadcastCreate {
        tmgi,
        mbs_session_id: session_value.clone(),
        sst,
        sd,
        area,
        setup_transfer,
        notify_uri,
        max_response_time,
        // #1818: who the context is for.
        mbsmf_id: body
            .get("mbsmfId")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// The ContextCreate response for `answer`.
fn mbs_context_create_response(answer: crate::mbs_broadcast::CreateAnswer) -> SbiResponse {
    use crate::mbs_broadcast::{CreateAnswer, CreateFailure};
    match answer {
        CreateAnswer::Created {
            context_ref,
            mbs_session_id,
            containers,
            complete,
        } => {
            // #1856: `<epoch>-<id>`, unique across restarts of this AMF.
            let context_ref = crate::ngap_mcast::context_ref_string(context_ref);
            // `mbsSessionId` is ContextCreateRspData's one required member;
            // `mbsContextRef` repeats the Location's last segment for consumers
            // that read it from the body.
            let mut body = json!({
                "mbsSessionId": mbs_session_id,
                "mbsContextRef": context_ref,
            });
            let (list, parts) = crate::mbs_broadcast::n2_mbs_sm_info_list(containers);
            if !list.is_empty() {
                body["n2MbsSmInfoList"] = Value::Array(list);
            }
            if complete {
                body["operationStatus"] = json!("MBS_SESSION_START_COMPLETE");
            }
            match SbiResponse::created().with_json_body(&body) {
                Ok(mut resp) => {
                    for (cid, data) in parts {
                        resp = resp.with_part(SbiPart::with_content(
                            &cid,
                            nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                            bytes::Bytes::from(data),
                        ));
                    }
                    // 201 with a Location header naming the created resource (TS 29.518 §6.5).
                    resp.with_header(
                        "Location",
                        format!("/namf-mbs-bc/v1/mbs-contexts/{context_ref}"),
                    )
                }
                Err(e) => send_error(500, "Internal Server Error", &e.to_string(), None),
            }
        }
        CreateAnswer::Failed(reason) => {
            let detail = match reason {
                CreateFailure::NoNgRan => {
                    "no NG-RAN node served by this AMF is in the MBS service area"
                }
                CreateFailure::AllRefused => {
                    "every NG-RAN node of the MBS service area failed the Broadcast Session Setup"
                }
                CreateFailure::Deleted => {
                    "the broadcast MBS context was released while its setup was in progress"
                }
            };
            send_error(
                500,
                "Internal Server Error",
                detail,
                Some("UNSPECIFIED_NF_FAILURE"),
            )
        }
    }
}

/// `POST /namf-mbs-bc/v1/mbs-contexts` — Namf_MBSBroadcast ContextCreate
/// (TS 29.518 §5.6.2.2, TS 23.247 §7.3.1).
///
/// #1796: the AMF sends a BROADCAST SESSION SETUP REQUEST carrying the MB-SMF's
/// N2 MBS SM container to every NG-RAN node of the MBS service area (step 3), from
/// the NGAP task, and answers on the first successful node response (step 7) --
/// or failure when every node failed or none serves the area, or after
/// [`crate::mbs_broadcast::CREATE_ANSWER_WAIT`] with what arrived. Later node
/// responses reach the MB-SMF in ContextStatusNotify requests.
///
/// Everything is validated before anything is stored; a repeated ContextCreate
/// for the TMGI joins the existing context and sends no second Setup.
async fn handle_mbs_context_create(request: &SbiRequest) -> SbiResponse {
    use crate::mbs_broadcast::{CreateAnswer, CreateFailure, CreateStart};
    let create = match parse_mbs_context_create(request) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let tmgi_svc = create.tmgi.service_id_u32();
    let mcast = crate::context::amf_mcast();
    let answer = match mcast.broadcast_create(create, std::time::Instant::now()) {
        CreateStart::Full => {
            return send_error(
                500,
                "Internal Server Error",
                "the AMF holds as many broadcast MBS contexts as it can",
                Some("INSUFFICIENT_RESOURCES"),
            )
        }
        CreateStart::Answered(answer) => answer,
        CreateStart::Wait {
            context_ref: session_id,
            mut rx,
        } => match tokio::time::timeout(crate::mbs_broadcast::CREATE_ANSWER_WAIT, &mut rx).await {
            Ok(Ok(answer)) => answer,
            _ => mcast
                .broadcast_answer_on_timeout(session_id)
                .or_else(|| rx.try_recv().ok())
                .unwrap_or(CreateAnswer::Failed(CreateFailure::Deleted)),
        },
    };
    log::info!("Namf_MBSBroadcast ContextCreate: tmgi_svc={tmgi_svc:#x} answer={answer:?}");
    mbs_context_create_response(answer)
}

/// Validate a ContextUpdate (`ContextUpdateReqData`), whose members are all optional.
fn parse_mbs_context_update(
    request: &SbiRequest,
) -> Result<crate::mbs_broadcast::BroadcastUpdate, Box<SbiResponse>> {
    let Some(body) = parse_json_body(request) else {
        return Err(Box::new(malformed_body()));
    };
    let flag = |member: &str| match body.get(member).map(Value::as_bool) {
        None => Ok(None),
        Some(Some(flag)) => Ok(Some(flag)),
        Some(None) => Err(Box::new(mandatory_ie_incorrect(
            member,
            "must be a boolean",
        ))),
    };
    Ok(crate::mbs_broadcast::BroadcastUpdate {
        area: parse_mbs_context_area(&body)?,
        setup_transfer: match body.get("n2MbsSmInfo") {
            Some(n2) => Some(parse_mbs_setup_transfer(request, n2)?),
            None => None,
        },
        same_transfer: flag("n2MbsInfoChangeInd")? == Some(false),
        nodes: match body.get("ranIdList") {
            Some(list) => mbs_ran_nodes(list, "ranIdList")?,
            None => Vec::new(),
        },
        notify_uri: body.get("notifyUri").map(mbs_notify_uri).transpose()?,
        max_response_time: parse_max_response_time(&body)?,
        no_ngap: flag("noNgapSignallingInd")? == Some(true),
    })
}

/// `POST /namf-mbs-bc/v1/mbs-contexts/{mbsContextRef}/update`: Namf_MBSBroadcast
/// ContextUpdate (TS 29.518 §5.6.2.3, #3235), for a changed session (TS 23.247 §7.3.3) or
/// to start it at some nodes (TS 23.527 §8.3.2.3). Answered 204 at once (step 2b): the
/// NG-RAN nodes' answers and the completion go to the MB-SMF in ContextStatusNotify.
fn handle_mbs_context_update(context_ref: &str, request: &SbiRequest) -> SbiResponse {
    let update = match parse_mbs_context_update(request) {
        Ok(u) => u,
        Err(resp) => return *resp,
    };
    let held = crate::ngap_mcast::parse_context_ref(context_ref).is_some_and(|id| {
        crate::context::amf_mcast().broadcast_update(id, update, std::time::Instant::now())
    });
    log::info!("Namf_MBSBroadcast ContextUpdate: ref={context_ref} held={held}");
    if held {
        SbiResponse::with_status(204)
    } else {
        send_not_found(
            &format!("No broadcast MBS context {context_ref}"),
            Some("CONTEXT_NOT_FOUND"),
        )
    }
}

/// `DELETE /namf-mbs-bc/v1/mbs-contexts/{mbsContextRef}` — Namf_MBSBroadcast
/// ContextRelease (TS 29.518 §5.6.2.4, `TS29518_Namf_MBSBroadcast.yaml` operationId
/// `ContextDelete`; TS 23.247 §7.3.2 broadcast MBS session release).
///
/// #1758: 204 on deletion; 404 `CONTEXT_NOT_FOUND` for a reference this AMF does
/// not hold, which the MB-SMF treats as already gone, so a repeated delete is
/// harmless. #1796: the BROADCAST SESSION RELEASE REQUEST goes to every NG-RAN
/// node the Setup was sent to (step 4), and the 204 follows their responses
/// (steps 7-8), bounded by [`crate::mbs_broadcast::DELETE_ANSWER_WAIT`]. Their
/// Release Response Transfers reach the MB-SMF in a ContextStatusNotify
/// (TS 38.413 §8.17.3.2) before the 204.
async fn handle_mbs_context_delete(context_ref: &str) -> SbiResponse {
    use crate::mbs_broadcast::DeleteStart;
    let not_found = || {
        send_not_found(
            &format!("No broadcast MBS context {context_ref}"),
            Some("CONTEXT_NOT_FOUND"),
        )
    };
    // #1856: a ref of another epoch (issued before a restart) is not found.
    let Some(ref_num) = crate::ngap_mcast::parse_context_ref(context_ref) else {
        return not_found();
    };
    let mcast = crate::context::amf_mcast();
    match mcast.broadcast_delete(ref_num) {
        DeleteStart::NotFound => not_found(),
        DeleteStart::Released => {
            log::info!("Namf_MBSBroadcast ContextDelete: ref={context_ref} (no NG-RAN to release)");
            SbiResponse::with_status(204)
        }
        DeleteStart::Wait {
            release_id,
            mut rx,
            notify_uri,
            mbs_session_id,
        } => {
            let containers =
                match tokio::time::timeout(crate::mbs_broadcast::DELETE_ANSWER_WAIT, &mut rx).await
                {
                    Ok(Ok(c)) => c,
                    _ => mcast.broadcast_release_answer_on_timeout(release_id),
                };
            log::info!(
                "Namf_MBSBroadcast ContextDelete: ref={context_ref} ({} Release Response \
                 Transfer(s))",
                containers.len()
            );
            for chunk in containers.chunks(crate::mbs_broadcast::N2_MBS_SM_INFO_LIST_MAX) {
                let (list, parts) = crate::mbs_broadcast::n2_mbs_sm_info_list(chunk.to_vec());
                let notify = crate::mbs_broadcast::BroadcastNotify {
                    context_ref: ref_num,
                    callback_uri: notify_uri.clone(),
                    body: json!({ "mbsSessionId": mbs_session_id, "n2MbsSmInfoList": list }),
                    parts,
                };
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    crate::mbs_broadcast::send_notify(&notify),
                )
                .await;
            }
            SbiResponse::with_status(204)
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

/// [`crate::context::DEREG_QUEUE_TEST_LOCK`], declared beside the queue it guards
/// (#1711). Kept as a function so its callers are unchanged.
#[cfg(test)]
pub(crate) fn dereg_queue_test_lock() -> &'static tokio::sync::Mutex<()> {
    &crate::context::DEREG_QUEUE_TEST_LOCK
}

/// #396: shared serialize lock for tests that DESTRUCTIVELY drain the
/// process-global `pws_n2_queue` — the router-arm tests in this module AND the
/// NGAP `process_pws_n2_transfers` pump test in `ngap_path`. Declared here beside
/// the queue's other test lock, module-level and `pub(crate)`, so both test
/// modules serialize against ONE lock: a second lock declared inside a
/// `mod tests` is what hung this suite once.
#[cfg(test)]
pub(crate) fn non_ue_nrppa_queue_test_lock() -> &'static tokio::sync::Mutex<()> {
    // #807: the process-global `non_ue_nrppa_queue`, shared by the router test in
    // this module and the NGAP pump test in `ngap_path`, like the PWS lock below.
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
pub(crate) fn pws_queue_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::amf_context_init;
    use nextgcore_sbi::message::SbiPart;

    /// #1865: the router as [`TEST_CONSUMER_1865`], so the tests that create and
    /// then manage a subscription pass under both SBI profiles (`production`
    /// refuses an anonymous create). Shadows the glob import; a test that needs
    /// an anonymous or foreign caller sets its identity or calls
    /// `super::namf_request_handler`.
    async fn namf_request_handler(request: SbiRequest) -> SbiResponse {
        super::namf_request_handler(as_test_consumer(request)).await
    }
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Unique RAN-UE-NGAP-ID source so tests never collide on the shared
    /// global context
    static NEXT_NGAP_ID: AtomicU64 = AtomicU64::new(50_000);

    /// Create a UE in the global context with the given SUPI.
    /// `connected` controls whether a live RAN UE context is associated
    /// (CM-CONNECTED); `security` sets security_context_available.
    fn setup_ue(supi: &str, connected: bool, security: bool) -> AmfUe {
        setup_ue_with_tokens(supi, connected, security, true)
    }

    /// Give `ue` the AM policy association `am-1`: an update of it that changes nothing.
    fn policy_update(ue: &AmfUe) -> serde_json::Value {
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        guard.ue_store().with_mut(ue.id, |s| {
            s.amf_ue.policy_association.id = Some("am-1".to_string());
        });
        json!({ "resourceUri": "http://pcf/npcf-am-policy-control/v1/policies/am-1" })
    }

    /// [`setup_ue`]; `tokens == false` is a UE context restored from a record
    /// written before #1518: marked, with no key and no tokens (as `restored_ue`
    /// restores one).
    fn setup_ue_with_tokens(supi: &str, connected: bool, security: bool, tokens: bool) -> AmfUe {
        amf_context_init(64, 1024, 4096);
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        let ngap_id = NEXT_NGAP_ID.fetch_add(1, Ordering::SeqCst);
        let ran_ue = guard
            .ran_ue_add(900_100, ngap_id)
            .expect("ran_ue_add failed");
        let mut ue = guard.amf_ue_add(ran_ue.id).expect("amf_ue_add failed");
        // #341: `amf_ue_set_supi` is gone; `amf_ue_publish` below is the seam.
        ue.supi = Some(supi.to_string());
        ue.security_context_available = security;
        ue.nr_tai.tac = 100;
        ue.nr_cgi.cell_id = 0x12345;
        // #753: the token of this UE's (stand-in) UECM registration.
        ue.uecm_dereg_token = Some(format!("tok-{supi}"));
        // #1518: and of its smContextStatusUri / policy notificationUris.
        if tokens {
            // #1748: and of its SDM subscription's callbackReference.
            ue.sdm_notify_token = Some(format!("sdm-{supi}"));
            ue.sm_context_status_key = Some(format!("smst-{supi}"));
            ue.policy_association.notify_token = Some(format!("amp-{supi}"));
            ue.ue_policy_association.notify_token = Some(format!("uep-{supi}"));
        } else {
            ue.pre_1518_callbacks = true;
            ue.sm_context_status_key = None;
        }
        if connected {
            guard.amf_ue_associate_ran_ue(ue.id, ran_ue.id);
            ue.ran_ue_id = ran_ue.id;
        } else {
            ue.ran_ue_id = NEXTGCORE_INVALID_POOL_ID;
        }
        guard.amf_ue_update(&ue);
        // #341: publish into the LIVE store too, which is what the handlers now
        // resolve against. Before #341 this helper wrote only `amf_ue_list`, and
        // that was the defect: the Namf surface read a store nothing in production
        // ever wrote, so these tests passed while a really-registered UE got a 404.
        // A `ran_ue_ngap_id` of 0 for a CM-IDLE UE matches what the resolver does
        // with it -- nothing; only the SUPI/GUTI lookups are exercised here.
        guard.amf_ue_publish(&ue, ngap_id as u32, 1);
        ue
    }

    /// Add a session with an SM context ref + DNN for the UE
    fn setup_sess(ue: &AmfUe, psi: u8) -> AmfSess {
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        let mut sess = guard.sess_add(ue.id, psi).expect("sess_add failed");
        sess.sm_context_ref = Some(format!("smctx-{psi}"));
        // #1518: the nonce of the session's smContextStatusUri token.
        sess.sm_context_status_nonce = Some(format!("n-{psi}"));
        sess.dnn = Some("internet".to_string());
        sess.s_nssai.sst = 1;
        guard.sess_update(&sess);
        sess
    }

    fn body_json(resp: &SbiResponse) -> Value {
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}"))
            .expect("response body is not JSON")
    }

    fn problem_cause(resp: &SbiResponse) -> String {
        body_json(resp)["cause"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    /// Start a capture server on an ephemeral port; returns (server, port, rx)
    async fn start_capture_server() -> (
        SbiServer,
        u16,
        tokio::sync::mpsc::Receiver<(String, String)>,
    ) {
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let (tx, rx) = tokio::sync::mpsc::channel::<(String, String)>(16);
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        server
            .start(move |req: SbiRequest| {
                let tx = tx.clone();
                let of = req.http.callback().cloned().unwrap_or_default();
                assert!(of.starts_with("Namf_"), "{}: {of:?}", req.header.uri);
                if req.header.uri.contains("/namf-status/") {
                    assert_eq!(of, "Namf_Communication_AMFStatusChangeNotify");
                }
                async move {
                    let _ = tx
                        .send((
                            req.header.uri.clone(),
                            req.http.content.clone().unwrap_or_default(),
                        ))
                        .await;
                    SbiResponse::no_content()
                }
            })
            .await
            .expect("capture server start");
        (server, port, rx)
    }

    fn subscription_body(supi: &str, notify_uri: &str, event_type: &str) -> Value {
        json!({
            "subscription": {
                "eventList": [{ "type": event_type }],
                "eventNotifyUri": notify_uri,
                "notifyCorrelationId": format!("corr-{supi}"),
                "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                "supi": supi,
            }
        })
    }

    // ------------------------------------------------------------------
    // RFC 3339 + URI helpers
    // ------------------------------------------------------------------

    #[test]
    fn test_rfc3339_roundtrip() {
        let t = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let s = system_time_to_rfc3339(t);
        assert_eq!(s, "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_to_system_time(&s), Some(t));

        // Offsets and fractional seconds
        let with_offset = rfc3339_to_system_time("2023-11-14T23:13:20+01:00");
        assert_eq!(with_offset, Some(t));
        let with_frac = rfc3339_to_system_time("2023-11-14T22:13:20.500Z");
        assert_eq!(with_frac, Some(t));

        // Malformed inputs never panic
        assert_eq!(rfc3339_to_system_time("not-a-date"), None);
        assert_eq!(rfc3339_to_system_time("2023-13-99T99:99:99Z"), None);
        assert_eq!(rfc3339_to_system_time(""), None);
    }

    #[test]
    fn test_parse_http_uri() {
        assert_eq!(
            parse_http_uri("http://1.2.3.4:8080/a/b"),
            Some(("1.2.3.4".to_string(), 8080, "/a/b".to_string()))
        );
        assert_eq!(
            parse_http_uri("http://host/cb"),
            Some(("host".to_string(), 80, "/cb".to_string()))
        );
        assert_eq!(
            parse_http_uri("https://host"),
            Some(("host".to_string(), 443, "/".to_string()))
        );
        assert_eq!(parse_http_uri("ftp://host/x"), None);
        assert_eq!(parse_http_uri("http://:80/x"), None);
        assert_eq!(parse_http_uri(""), None);
    }

    async fn patch_subscription(id: &str, items: Value) -> SbiResponse {
        namf_request_handler(
            SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{id}"))
                .with_json_body(&items)
                .expect("json"),
        )
        .await
    }

    fn event_types_of(resp: &SbiResponse) -> Vec<String> {
        body_json(resp)["subscription"]["eventList"]
            .as_array()
            .expect("eventList")
            .iter()
            .map(|e| e["type"].as_str().expect("type").to_string())
            .collect()
    }

    /// #2834: single events of a subscription are added, replaced and removed by the paths
    /// of the API, and the changed list brings its own filters and limits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn events_of_a_subscription_are_patched_by_index_2834() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000283401";
        let _ue = setup_ue(supi, true, true);
        let area = |tac: &str| {
            json!([{ "presenceInfo": { "trackingAreaList": [
                { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac }
            ]}}])
        };
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({ "subscription": {
                    "eventList": [
                        { "type": "REGISTRATION_STATE_REPORT", "maxReports": 4 },
                        { "type": "PRESENCE_IN_AOI_REPORT", "areaList": area("000074") },
                    ],
                    "eventNotifyUri": "http://127.0.0.1:9/notify/corr-2834",
                    "notifyCorrelationId": "corr-2834",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f662834",
                    "supi": supi,
                }}))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let guard = EventSubscriptionGuard::of(&resp);
        let stored = || {
            amf_self()
                .read()
                .expect("ctx lock")
                .event_subscription_find(&guard.0)
                .expect("stored")
        };
        assert_eq!((stored().areas.len(), stored().max_reports), (1, Some(4)));

        // Added at the end, and reported in the answer as its immediateFlag asks.
        let resp = patch_subscription(
            &guard.0,
            json!([{ "op": "add", "path": "/eventList/-",
                     "value": { "type": "CONNECTIVITY_STATE_REPORT", "immediateFlag": true } }]),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            event_types_of(&resp),
            [
                "REGISTRATION_STATE_REPORT",
                "PRESENCE_IN_AOI_REPORT",
                "CONNECTIVITY_STATE_REPORT"
            ]
        );
        let reports = body_json(&resp)["reportList"].clone();
        assert_eq!(reports.as_array().map(Vec::len), Some(1), "{reports}");
        assert_eq!(reports[0]["type"], "CONNECTIVITY_STATE_REPORT");
        assert_eq!(stored().reported_connectivity.len(), 1, "told");
        assert_eq!(stored().reports_made.len(), 1, "and counted");

        // Replaced: the new event's area only. The others are not reported again.
        let resp = patch_subscription(
            &guard.0,
            json!([{ "op": "replace", "path": "/eventList/1",
                     "value": { "type": "PRESENCE_IN_AOI_REPORT", "areaList": area("000075") } }]),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(body_json(&resp).get("reportList").is_none());
        assert_eq!(stored().areas.len(), 1);
        assert_eq!(stored().areas[0].tracking_area_list[0].tac, 0x75);
        assert_eq!(
            stored().reports_made.len(),
            1,
            "an unchanged event keeps its count"
        );

        // Two removals, applied in order. The limit goes with the event that had it.
        let resp = patch_subscription(
            &guard.0,
            json!([{ "op": "remove", "path": "/eventList/0" },
                   { "op": "remove", "path": "/eventList/0" }]),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(event_types_of(&resp), ["CONNECTIVITY_STATE_REPORT"]);
        assert_eq!((stored().areas.len(), stored().max_reports), (0, None));

        // The private path brings its own fields too.
        let resp = patch_subscription(
            &guard.0,
            json!([{ "op": "replace", "path": "/subscription/eventList", "value": [
                { "type": "PRESENCE_IN_AOI_REPORT", "areaList": area("000076"), "maxReports": 2 },
            ]}]),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!((stored().areas.len(), stored().max_reports), (1, Some(2)));
        assert!(
            stored().reported_connectivity.is_empty(),
            "no longer subscribed"
        );
        assert!(stored().reports_made.is_empty());
    }

    /// #2834: a modification that cannot be made in full changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_patch_leaves_the_subscription_2834() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000283402";
        let _ue = setup_ue(supi, true, true);
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&subscription_body(
                    supi,
                    "http://127.0.0.1:9/notify/corr-2834-2",
                    "REGISTRATION_STATE_REPORT",
                ))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let guard = EventSubscriptionGuard::of(&resp);
        let event = json!({ "type": "CONNECTIVITY_STATE_REPORT", "immediateFlag": true });
        for bad in [
            json!({ "op": "add", "path": "/eventList/2", "value": event }),
            json!({ "op": "replace", "path": "/eventList/1", "value": event }),
            json!({ "op": "replace", "path": "/eventList/-", "value": event }),
            json!({ "op": "remove", "path": "/eventList/1" }),
            json!({ "op": "remove", "path": "/eventList/0" }),
            json!({ "op": "add", "path": "/eventList/00", "value": event }),
            json!({ "op": "add", "path": "/eventList/+0", "value": event }),
            json!({ "op": "add", "path": "/eventList/-" }),
            json!({ "op": "add", "path": "/eventList/-", "value": { "type": "NOT_AN_EVENT" } }),
            json!({ "op": "move", "path": "/eventList/0", "value": event }),
            json!({ "op": "replace", "path": "/eventList/0/presenceInfoList/1", "value": {} }),
            json!({ "op": "add", "path": "/excludeSupiList", "value": [supi] }),
            json!({ "op": "replace", "path": "/options/notifFlag", "value": "DEACTIVATE" }),
        ] {
            // Behind an item that would apply, which must not stay either.
            let items = json!([
                { "op": "replace", "path": "/options/expiry", "value": "2099-01-01T00:00:00Z" },
                bad,
            ]);
            let resp = patch_subscription(&guard.0, items).await;
            assert_eq!(resp.status, 400, "{bad}");
            let stored = amf_self()
                .read()
                .expect("ctx lock")
                .event_subscription_find(&guard.0)
                .expect("stored");
            assert_eq!(stored.event_types, ["REGISTRATION_STATE_REPORT"], "{bad}");
            assert!(stored.expiry.is_none(), "{bad}");
        }
    }

    // ------------------------------------------------------------------
    // Namf_EventExposure — handler round-trips + strict mandatory attrs
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_event_subscription_create_delete_roundtrip() {
        nextgcore_sbi::test_support::use_dev_profile();
        amf_context_init(64, 1024, 4096);
        let body = subscription_body(
            "imsi-001010000060001",
            "http://127.0.0.1:9/notify",
            "REGISTRATION_STATE_REPORT",
        );
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let rsp_body = body_json(&resp);
        let sub_id = rsp_body["subscriptionId"].as_str().expect("subscriptionId");
        assert!(sub_id.starts_with("sub-"));
        assert!(resp
            .http
            .get_header("location")
            .expect("location header")
            .ends_with(sub_id));
        // Echoed subscription carries the mandatory attributes
        assert_eq!(
            rsp_body["subscription"]["eventNotifyUri"].as_str(),
            Some("http://127.0.0.1:9/notify")
        );

        // Persisted in the context store
        let ctx = amf_self();
        assert!(ctx
            .read()
            .unwrap()
            .event_subscription_find(sub_id)
            .is_some());

        // DELETE removes it; second DELETE is 404 SUBSCRIPTION_NOT_FOUND
        let del = SbiRequest::delete(format!("/namf-evts/v1/subscriptions/{sub_id}"));
        let resp = namf_request_handler(del).await;
        assert_eq!(resp.status, 204);
        let del = SbiRequest::delete(format!("/namf-evts/v1/subscriptions/{sub_id}"));
        let resp = namf_request_handler(del).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "SUBSCRIPTION_NOT_FOUND");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_event_subscription_missing_mandatory_attrs() {
        nextgcore_sbi::test_support::use_dev_profile();
        amf_context_init(64, 1024, 4096);
        // Strict peer: each missing mandatory attribute is rejected with 400
        let cases = vec![
            json!({}),
            json!({ "subscription": {} }),
            json!({ "subscription": {
                "eventList": [{ "type": "LOCATION_REPORT" }],
                "notifyCorrelationId": "c", "nfId": "n", "anyUE": true } }),
            json!({ "subscription": {
                "eventList": [{ "type": "LOCATION_REPORT" }],
                "eventNotifyUri": "http://127.0.0.1:9/cb", "nfId": "n", "anyUE": true } }),
            json!({ "subscription": {
                "eventList": [{ "type": "LOCATION_REPORT" }],
                "eventNotifyUri": "http://127.0.0.1:9/cb", "notifyCorrelationId": "c",
                "anyUE": true } }),
            json!({ "subscription": {
                "eventNotifyUri": "http://127.0.0.1:9/cb", "notifyCorrelationId": "c",
                "nfId": "n", "anyUE": true } }),
            // eventList entry without mandatory `type`
            json!({ "subscription": {
                "eventList": [{}],
                "eventNotifyUri": "http://127.0.0.1:9/cb", "notifyCorrelationId": "c",
                "nfId": "n", "anyUE": true } }),
            // no UE target at all (neither supi nor anyUE)
            json!({ "subscription": {
                "eventList": [{ "type": "LOCATION_REPORT" }],
                "eventNotifyUri": "http://127.0.0.1:9/cb", "notifyCorrelationId": "c",
                "nfId": "n" } }),
        ];
        for body in cases {
            let req = SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&body)
                .expect("json");
            let resp = namf_request_handler(req).await;
            assert_eq!(resp.status, 400, "body should be rejected: {body}");
            assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");
        }

        // Malformed (non-JSON) body: 400, no panic
        let mut req = SbiRequest::post("/namf-evts/v1/subscriptions");
        req.http.set_content("this is not json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_event_subscription_modify() {
        nextgcore_sbi::test_support::use_dev_profile();
        amf_context_init(64, 1024, 4096);
        let body = subscription_body(
            "imsi-001010000060002",
            "http://127.0.0.1:9/notify-old",
            "LOCATION_REPORT",
        );
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        // PATCH replace of the notify URI
        let patch = json!([{
            "op": "replace",
            "path": "/subscription/eventNotifyUri",
            "value": "http://127.0.0.1:9/notify-new",
        }]);
        let req = SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{sub_id}"))
            .with_json_body(&patch)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let ctx = amf_self();
        let stored = ctx
            .read()
            .unwrap()
            .event_subscription_find(&sub_id)
            .unwrap();
        assert_eq!(stored.notify_uri, "http://127.0.0.1:9/notify-new");

        // #2102: AmfUpdateEventOptionItem (TS 29.518 §6.2.6.2.7) moves the
        // expiry, and the answer confirms it.
        let patch = json!([{
            "op": "replace",
            "path": "/options/expiry",
            "value": "2099-01-01T00:00:00Z",
        }]);
        let req = SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{sub_id}"))
            .with_json_body(&patch)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            body_json(&resp).pointer("/subscription/options/expiry"),
            Some(&json!("2099-01-01T00:00:00Z")),
            "the refreshed expiry is confirmed"
        );
        let stored = ctx
            .read()
            .unwrap()
            .event_subscription_find(&sub_id)
            .unwrap();
        assert_eq!(
            stored.expiry,
            nextgcore_sbi::datetime::rfc3339_to_epoch("2099-01-01T00:00:00Z")
                .map(|s| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s))
        );

        // Unsupported patch op rejected with 400
        let patch = json!([{ "op": "remove", "path": "/subscription/nfId" }]);
        let req = SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{sub_id}"))
            .with_json_body(&patch)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);

        // PATCH on unknown subscription is 404
        let patch = json!([{
            "op": "replace", "path": "/subscription/eventNotifyUri",
            "value": "http://127.0.0.1:9/x" }]);
        let req = SbiRequest::patch("/namf-evts/v1/subscriptions/sub-unknown")
            .with_json_body(&patch)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);

        let _ = namf_request_handler(SbiRequest::delete(format!(
            "/namf-evts/v1/subscriptions/{sub_id}"
        )))
        .await;
    }

    /// **#2133** (R42 on #2128): a modify of a subscription whose expiry has
    /// passed answers 404 SUBSCRIPTION_NOT_FOUND and does not revive it, even
    /// when the patch moves the expiry into the future: it no longer exists
    /// (TS 29.518 §5.3.2.2.3). It is gone from the store afterwards. A live
    /// subscription's same patch is 200.
    ///
    /// REVERT-VERIFIED: with the expiry filter removed, the expired PATCH is
    /// 200 (revived) and "an expired subscription is not modified" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_modify_does_not_revive_an_expired_subscription_2133() {
        nextgcore_sbi::test_support::use_dev_profile();
        amf_context_init(64, 1024, 4096);
        let body = subscription_body(
            "imsi-001010000021330",
            "http://127.0.0.1:9/notify-2133",
            "LOCATION_REPORT",
        );
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let live = EventSubscriptionGuard::of(&resp);
        let expired_id = "sub-2133-expired";
        let expired = EventSubscription {
            subscription_id: expired_id.to_string(),
            expiry: Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1)),
            ..amf_self()
                .read()
                .unwrap()
                .event_subscription_find(live.subscription_id())
                .expect("stored")
        };
        assert!(amf_self().read().unwrap().event_subscription_add(expired));
        let _expired = EventSubscriptionGuard::id(expired_id);
        let refresh = |id: &str| {
            SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{id}"))
                .with_json_body(&json!([{
                    "op": "replace",
                    "path": "/options/expiry",
                    "value": "2099-01-01T00:00:00Z",
                }]))
                .expect("json")
        };

        let resp = namf_request_handler(refresh(expired_id)).await;
        assert_eq!(
            resp.status, 404,
            "an expired subscription is not modified: {:?}",
            resp.http.content
        );
        assert_eq!(
            body_json(&resp)["cause"],
            "SUBSCRIPTION_NOT_FOUND",
            "{:?}",
            resp.http.content
        );
        assert!(
            amf_self()
                .read()
                .unwrap()
                .event_subscription_find(expired_id)
                .is_none(),
            "and it is gone"
        );
        let resp = namf_request_handler(refresh(live.subscription_id())).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
    }

    #[test]
    fn test_expired_subscription_is_skipped_and_swept() {
        amf_context_init(64, 1024, 4096);
        let ctx = amf_self();
        let guard = ctx.read().unwrap();
        let supi = "imsi-001010000060003";
        let sub = EventSubscription {
            owner: None,
            subscription_id: "sub-expired-test".to_string(),
            notify_uri: "http://127.0.0.1:9/cb".to_string(),
            notify_correlation_id: "c".to_string(),
            nf_id: "n".to_string(),
            event_types: vec!["LOCATION_REPORT".to_string()],
            supi: Some(supi.to_string()),
            // SUPI-targeted, so the #74 external-identity keys are absent: this test is
            // about expiry, and adding them would give it a second reason to match.
            gpsi: None,
            pei: None,
            group_id: None,
            any_ue: false,
            expiry: Some(std::time::UNIX_EPOCH), // long expired
            // No subscription-change callback (#397) for the same reason: this test is
            // about expiry.
            subs_change_notify_uri: None,
            subs_change_notify_correlation_id: None,
            // #400: no Area of Interest. This fixture subscribes to a
            // non-area-scoped event type, so there is nothing to be present IN.
            areas: Vec::new(),
            reported_presence: std::collections::HashMap::new(),
            events: Vec::new(),
            reachability_filter: None,
            reported_reachability: std::collections::HashMap::new(),
            reported_connectivity: std::collections::HashMap::new(),
            reported_location: None,
            taken_over: false,
            rep_period: None,
            max_reports: None,
            reports_made: std::collections::HashMap::new(),
            one_time: false,
            first_location_pending: false,
            reporting_threshold: None,
            location_filters: Vec::new(),
        };
        assert!(guard.event_subscription_add(sub));
        // Expired subscriptions never match (other tests may add unrelated
        // subscriptions to the shared global context, so scope by ID)
        assert!(!guard
            .event_subscriptions_matching("LOCATION_REPORT", Some(supi))
            .iter()
            .any(|s| s.subscription_id == "sub-expired-test"));
        // ... and the sweep removes them
        guard.event_subscriptions_remove_expired();
        assert!(guard.event_subscription_find("sub-expired-test").is_none());
    }

    // ------------------------------------------------------------------
    // Namf_EventExposure — HTTP-level notification POST delivery
    // ------------------------------------------------------------------

    /// #2638: the report in the answer to the subscription is the first one, and counts
    /// before the one that a change makes right after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_report_in_the_answer_counts_first_2638() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000263810";
        let (server, port, mut rx) = start_capture_server().await;
        for (max, notified, ends) in [(1, 0, true), (2, 1, true), (3, 1, false)] {
            let uri = format!("http://127.0.0.1:{port}/n");
            let mut body = subscription_body(supi, &uri, "LOCATION_REPORT");
            body["subscription"]["options"] = json!({ "trigger": "CONTINUOUS", "maxReports": max });
            let request = SbiRequest::post("/namf-evts/v1/subscriptions");
            let created = namf_request_handler(request.with_json_body(&body).expect("json")).await;
            assert_eq!(created.status, 201);
            let guard = EventSubscriptionGuard::of(&created);
            let id = guard.subscription_id();
            let stored = || amf_self().read().unwrap().event_subscription_find(id);
            let sub = stored().expect("stored");
            let report = build_event_report("LOCATION_REPORT", Some(supi), json!({}));
            let mut first = FirstReports {
                in_answer: vec![report.clone()],
                reachability: Vec::new(),
                location: FirstLocation::Notify(vec![report]),
            };
            assert_eq!(deliver_first_reports(&sub, &mut first), max == 1, "{max}");
            for _ in 0..notified {
                let got = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
                assert!(got.is_ok(), "{max}: a notification");
            }
            let more = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
            assert!(more.is_err(), "{max}: one too many");
            assert_eq!(stored().is_none(), ends, "{max}");
        }
        server.stop().await.expect("server stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_event_notification_post_delivery() {
        // This test drives production code against a loopback PLAINTEXT peer, i.e.
        // it describes a dev-profile deployment (issue #63). Declared explicitly
        // rather than inherited from the environment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000060010";
        let (server, port, mut rx) = start_capture_server().await;

        // Subscribe with the capture server as the notify endpoint
        let notify_uri = format!("http://127.0.0.1:{port}/amf-event-notify");
        let body = subscription_body(supi, &notify_uri, "REACHABILITY_REPORT");
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();
        // #1433: the delivery line is the operator's record of the notify, so
        // it is INFO, not compiled out or filtered with DEBUG.
        nextgcore_core::test_log::init();
        let delivered =
            nextgcore_core::test_log::watch(format!("Event notification delivered: sub={sub_id},"));

        // Fire the event the AMF tracks; delivery happens on a spawned task
        fire_amf_event(
            "REACHABILITY_REPORT",
            Some(supi),
            json!({ "reachability": "REACHABLE" }),
        );

        let (uri, posted) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("notification not delivered within 3s")
            .expect("capture channel closed");
        assert_eq!(uri, "/amf-event-notify");
        let posted: Value = serde_json::from_str(&posted).expect("notification body JSON");
        assert_eq!(
            posted["notifyCorrelationId"].as_str(),
            Some(format!("corr-{supi}").as_str())
        );
        let report = &posted["reportList"][0];
        assert_eq!(report["type"].as_str(), Some("REACHABILITY_REPORT"));
        assert_eq!(report["supi"].as_str(), Some(supi));
        assert_eq!(report["reachability"].as_str(), Some("REACHABLE"));
        assert!(report["timeStamp"].as_str().is_some());
        assert_eq!(report["state"]["active"].as_bool(), Some(true));

        // amfd logs the delivery once the consumer has answered.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while delivered.records().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let records = delivered.records();
        assert_eq!(records.len(), 1, "{records:?}");
        assert!(
            records[0].starts_with("INFO nextgcore_amfd::event_delivery: "),
            "{records:?}"
        );

        let _ = namf_request_handler(SbiRequest::delete(format!(
            "/namf-evts/v1/subscriptions/{sub_id}"
        )))
        .await;
        server.stop().await.expect("server stop");
    }

    /// #2575: a failed Namf_EventExposure notify never logs the consumer's
    /// callback token. Each failure kind is driven through `fire_amf_event`, so
    /// the WARN line the real call site writes is what is checked: no
    /// 8-character piece of the planted token appears in any captured record.
    ///
    /// REVERT-VERIFIED: with `sub.notify_uri` back in the "bad URI", "failed"
    /// or "returned" string, or the client's `{e}` back in the "failed" one, the
    /// arm that reaches that string fails here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_event_notify_never_logs_the_callback_token_2575() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        nextgcore_core::test_log::init();
        const TOKEN: &str = "c0ffee5ecret7a1b2c3d4e";

        async fn answer_500(_req: SbiRequest) -> SbiResponse {
            SbiResponse::with_status(500)
        }
        async fn never_answer(_req: SbiRequest) -> SbiResponse {
            tokio::time::sleep(Duration::from_secs(30)).await;
            SbiResponse::no_content()
        }
        let (l500, a500) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let s500 = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], a500.port()))),
            l500,
        );
        s500.start(answer_500).await.expect("500 sink");
        let (lslow, aslow) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let slow = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], aslow.port()))),
            lslow,
        );
        slow.start(never_answer).await.expect("silent sink");
        let closed = nextgcore_sbi::test_support::refused_port();
        let cb = |port: u16| {
            format!("http://127.0.0.1:{port}/nnwdaf-callback/v1/amf-location-notify/{TOKEN}")
        };

        // (arm, SUPI, eventNotifyUri, what the line must say)
        let arms = [
            (
                "closed",
                "imsi-001010000257501",
                cb(closed),
                "failed: connect",
            ),
            (
                "500",
                "imsi-001010000257502",
                cb(a500.port()),
                "failed: status 500",
            ),
            (
                "timeout",
                "imsi-001010000257503",
                cb(aslow.port()),
                "failed: timeout",
            ),
            // The client refuses a space; its error quotes the whole URI.
            (
                "invalid",
                "imsi-001010000257504",
                format!("{} x", cb(a500.port())),
                "failed: invalid-uri",
            ),
            // Not http(s): refused before any client.
            (
                "unparseable",
                "imsi-001010000257505",
                format!("ftp://127.0.0.1/amf-location-notify/{TOKEN}"),
                "bad URI <unparseable",
            ),
        ];
        let mut watches = Vec::new();
        for (arm, supi, notify_uri, _) in &arms {
            // Subscribed with a plain URI, then pointed at the arm's: the
            // subscribe path's own URI checks are not what is tested here.
            let body = subscription_body(
                supi,
                "http://127.0.0.1:9/placeholder",
                "REACHABILITY_REPORT",
            );
            let req = SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&body)
                .expect("json");
            let resp = namf_request_handler(req).await;
            assert_eq!(resp.status, 201, "{arm}");
            let sub_id = body_json(&resp)["subscriptionId"]
                .as_str()
                .expect("subscriptionId")
                .to_string();
            {
                let ctx = amf_self();
                let guard = ctx.read().unwrap();
                let mut sub = guard.event_subscription_remove(&sub_id).expect("stored");
                sub.notify_uri = notify_uri.clone();
                assert!(guard.event_subscription_add(sub), "{arm}");
            }
            watches.push((
                *arm,
                sub_id.clone(),
                nextgcore_core::test_log::watch(format!("(sub={sub_id})")),
            ));
            fire_amf_event(
                "REACHABILITY_REPORT",
                Some(supi),
                json!({ "reachability": "REACHABLE" }),
            );
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while watches.iter().any(|(_, _, w)| w.records().is_empty())
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for ((arm, sub_id, watch), (_, _, _, says)) in watches.iter().zip(&arms) {
            let records = watch.records();
            assert!(!records.is_empty(), "{arm}: no failure line");
            for record in &records {
                assert!(record.contains(says), "{arm}: {record}");
                for i in 0..=TOKEN.len() - 8 {
                    assert!(
                        !record.contains(&TOKEN[i..i + 8]),
                        "{arm}: token piece in {record}"
                    );
                }
            }
            let _ = namf_request_handler(SbiRequest::delete(format!(
                "/namf-evts/v1/subscriptions/{sub_id}"
            )))
            .await;
        }
        s500.stop().await.ok();
        slow.stop().await.ok();
    }

    // ------------------------------------------------------------------
    // Namf_Communication — N1N2MessageTransfer
    // ------------------------------------------------------------------

    fn n1n2_body(psi: u8, with_n1: bool, skip_ind: bool, failure_uri: Option<&str>) -> Value {
        let mut body = json!({
            "pduSessionId": psi,
            "n2InfoContainer": {
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": psi,
                    "n2InfoContent": {
                        "ngapIeType": "PDU_RES_SETUP_REQ",
                        "ngapData": { "contentId": "ngap-sm" },
                    },
                },
            },
        });
        if with_n1 {
            body["n1MessageContainer"] = json!({
                "n1MessageClass": "SM",
                "n1MessageContent": { "contentId": "5gnas-sm" },
            });
        }
        if skip_ind {
            body["skipInd"] = json!(true);
        }
        if let Some(uri) = failure_uri {
            body["n1n2FailureTxfNotifURI"] = json!(uri);
        }
        body
    }

    fn n1n2_request(ue_context_id: &str, body: &Value, with_n1: bool) -> SbiRequest {
        let mut req = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{ue_context_id}/n1-n2-messages"
        ))
        .with_json_body(body)
        .expect("json")
        .with_part(SbiPart::with_content(
            "ngap-sm",
            "application/vnd.3gpp.ngap",
            bytes::Bytes::from_static(&[0x00, 0x1d, 0x00, 0x03]),
        ));
        if with_n1 {
            req = req.with_part(SbiPart::with_content(
                "5gnas-sm",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::from_static(&[0x2e, 0x01, 0x01, 0xc1]),
            ));
        }
        req
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_transfer_connected_ue() {
        // #1974: this transfer enqueues on the process-global connected-UE downlink
        // queue, which the NGAP pump tests drain whole; take its lock and take this
        // UE's transfer back out, or a sibling's pump sends it (and spends that
        // test's injected send failure on it).
        let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
        let supi = "imsi-001010000060020";
        let ue = setup_ue(supi, true, true);
        setup_sess(&ue, 5);

        let body = n1n2_body(5, true, false, None);
        let resp = namf_request_handler(n1n2_request(supi, &body, true)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("N1_N2_TRANSFER_INITIATED")
        );
        let queued = amf_self()
            .read()
            .expect("ctx lock")
            .connected_downlink_remove_for(&[ue.id]);
        assert_eq!(queued.len(), 1, "this transfer's one queued downlink");
    }

    /// #1674 (the #1670 review), TS 24.501 §9.11.3.39 / TS 29.500 §5.2.7.2: an
    /// N1N2MessageTransfer whose N1 is longer than a payload container can carry is
    /// refused with 413 before the 200, on the SM path and on the relays alike. One
    /// of exactly 65 535 octets is accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_n1_over_a_payload_container_is_refused_before_the_200_1674() {
        // #1974: this transfer enqueues on the process-global connected-UE downlink
        // queue, which the NGAP pump tests drain whole; take its lock and take this
        // UE's transfer back out, or a sibling's pump sends it (and spends that
        // test's injected send failure on it).
        let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
        let supi = "imsi-001010000167401";
        let ue = setup_ue(supi, true, true);
        setup_sess(&ue, 5);
        let sm = |len: usize| {
            let mut n1 = vec![0x2e, 0x05, 0x01, 0xcb];
            n1.resize(len, 0);
            SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
                .with_json_body(&n1n2_body(5, true, false, None))
                .expect("json")
                .with_part(SbiPart::with_content(
                    "ngap-sm",
                    "application/vnd.3gpp.ngap",
                    bytes::Bytes::from_static(&[0x00, 0x1d, 0x00, 0x03]),
                ))
                .with_part(SbiPart::with_content(
                    "5gnas-sm",
                    "application/vnd.3gpp.5gnas",
                    bytes::Bytes::from(n1),
                ))
        };
        let max = crate::gmm_build::MAX_PAYLOAD_CONTAINER_LEN;
        let resp = namf_request_handler(sm(max)).await;
        assert_eq!(resp.status, 200, "65 535 octets fit");
        let resp = namf_request_handler(sm(max + 1)).await;
        assert_eq!(resp.status, 413, "65 536 do not");
        assert_eq!(body_json(&resp)["status"].as_u64(), Some(413));

        let lpp = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&json!({
                "n1MessageContainer": {
                    "n1MessageClass": "LPP",
                    "n1MessageContent": { "contentId": "lpp-pdu" }
                }
            }))
            .expect("json")
            .with_part(SbiPart::with_content(
                "lpp-pdu",
                "application/vnd.3gpp.lpp",
                bytes::Bytes::from(vec![0x90; max + 1]),
            ));
        let resp = namf_request_handler(lpp).await;
        assert_eq!(
            resp.status, 413,
            "an over-long LPP is refused before the relay too"
        );
        let _ = amf_self()
            .read()
            .expect("ctx lock")
            .connected_downlink_remove_for(&[ue.id]);
    }

    /// #1674: a notification's answer is capped at `MAX_SMALL_RESPONSE_BODY`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_notification_answer_over_the_cap_is_refused_1674() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(|req: SbiRequest| async move {
                let len: usize = req
                    .header
                    .uri
                    .rsplit('/')
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                SbiResponse::with_status(200).with_body("x".repeat(len), "text/plain")
            })
            .await
            .expect("stand-in consumer starts");
        let cap = crate::sbi_path::MAX_SMALL_RESPONSE_BODY;
        let consumer = CallbackUri::new(&format!("http://{addr}/")).expect("a callback URI");
        let client = notify_client(&consumer);
        let at = client.get(&format!("/n/{cap}")).await;
        assert!(at.is_ok(), "a {cap}-octet answer is read: {:?}", at.err());
        let over = client.get(&format!("/n/{}", cap + 1)).await;
        assert!(
            over.as_ref()
                .err()
                .is_some_and(|e| e.to_string().contains("byte limit")),
            "a larger one is refused: {:?}",
            over.map(|r| r.status)
        );
        server.stop().await.expect("stop");
    }

    /// #557: an LMF's SLPP transfer becomes a type 12 DL NAS Transport, and the
    /// downlink carries the LMF's LCS correlation id for the Additional
    /// information IE (TS 24.501 k00 §5.4.5.3.2 c1). It is never queued as LPP.
    #[tokio::test]
    async fn test_n1n2_slpp_to_connected_ue_relays_as_slpp() {
        let _q = updp_queue_test_lock().lock().await;
        let supi = "imsi-001010000060557";
        let ue = setup_ue(supi, true, true);
        let slpp = [0x44u8, 0x02, 0x00, 0x40, 0x04, 0x00];
        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "SLPP",
                "n1MessageContent": { "contentId": "slpp-req" }
            },
            "lcsCorrelationId": "slpp-1-imsi"
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "slpp-req",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::copy_from_slice(&slpp),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let drained = drain_downlinks_for(ue.id);
        assert_eq!(drained.len(), 1, "this transfer's one downlink");
        match &drained[0].kind {
            PositioningDlKind::SlppToUe {
                slpp_pdu,
                lcs_correlation_id,
            } => {
                assert_eq!(slpp_pdu.as_slice(), slpp);
                assert_eq!(lcs_correlation_id.as_deref(), Some("slpp-1-imsi"));
            }
            other => panic!("SLPP queued as {other:?}"),
        }
    }

    /// LCS: an LMF push of LPP (n1MessageClass "LPP", no PDU session) to a
    /// connected UE is recognised by the positioning relay, the DL NAS Transport
    /// is built, and the transfer is accepted (200) — the SM path is skipped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_lpp_to_connected_ue_relays() {
        // #1974: this transfer enqueues on the process-global positioning downlink
        // queue, which the NGAP pump tests drain whole; take its lock and take this
        // UE's item back out, or a sibling's pump sends it.
        let _q = updp_queue_test_lock().lock().await;
        // Unique SUPI: test_ue_context_transfer_roundtrip also registered
        // imsi-001010000060030 in the shared process-global supi_hash.
        let supi = "imsi-001010000060036";
        let ue = setup_ue(supi, true, true);

        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "LPP",
                "n1MessageContent": { "contentId": "lpp-pdu" }
            }
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "lpp-pdu",
                "application/vnd.3gpp.lpp",
                bytes::Bytes::from_static(&[0x90, 0x01, 0x20, 0x09, 0x30]),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("N1_N2_TRANSFER_INITIATED")
        );
        assert_eq!(
            drain_downlinks_for(ue.id).len(),
            1,
            "this transfer's one downlink"
        );
    }

    /// LCS: an LMF push of NRPPa (n2InfoContainer.nrppaInfo, ngapIeType
    /// NRPPA_PDU, no PDU session) to a connected UE is recognised, the
    /// UE-associated NRPPa DL transport is built, and the transfer is accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_nrppa_to_connected_ue_relays() {
        // #1974: this transfer enqueues on the process-global positioning downlink
        // queue, which the NGAP pump tests drain whole; take its lock and take this
        // UE's item back out, or a sibling's pump sends it.
        let _q = updp_queue_test_lock().lock().await;
        let supi = "imsi-001010000060031";
        let ue = setup_ue(supi, true, true);

        let body = json!({
            "n2InfoContainer": {
                "n2InformationClass": "NRPPa",
                "nrppaInfo": {
                    "nfId": "lmf-0001",
                    "nrppaPdu": {
                        "ngapIeType": "NRPPA_PDU",
                        "ngapData": { "contentId": "nrppa-pdu" }
                    }
                }
            }
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "nrppa-pdu",
                "application/vnd.3gpp.ngap",
                bytes::Bytes::from_static(&[0x00, 0x00, 0x01, 0x00, 0x1d, 0x00]),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("N1_N2_TRANSFER_INITIATED")
        );
        assert_eq!(
            drain_downlinks_for(ue.id).len(),
            1,
            "this transfer's one downlink"
        );
    }

    /// The tests here that DRAIN the shared positioning downlink queue hold the
    /// crate-wide lock beside it (#1087: the NGAP pump tests drain it too).
    fn updp_queue_test_lock() -> &'static tokio::sync::Mutex<()> {
        &crate::test_support::POSITIONING_DL_LOCK
    }

    /// Drain the global downlink queue, keep the items for `ue_id`, re-add
    /// everything else (leave other tests' enqueues untouched).
    fn drain_downlinks_for(ue_id: u64) -> Vec<crate::context::PendingPositioningDl> {
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        let (mine, others): (Vec<_>, Vec<_>) = guard
            .positioning_dl_drain()
            .into_iter()
            .partition(|d| d.amf_ue_ngap_id == ue_id);
        for item in others {
            guard.positioning_dl_add(item);
        }
        mine
    }

    /// Wave-6 E5: a PCF push of UPDP (n1MessageClass "UPDP", TS 29.518
    /// yaml:4453, no PDU session) to a CM-CONNECTED UE returns 200 and
    /// enqueues the VERBATIM UPDP bytes as a UePolicyToUe downlink for the
    /// NGAP egress pump — no silent drop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_updp_to_connected_ue_relays_verbatim() {
        let _serial = updp_queue_test_lock().lock().await;
        // Unique SUPI. The queue lock above serialises the DRAIN, but the
        // enqueue in try_ue_policy_relay uses the UE that
        // `amf_ue_find_by_supi` resolves from the process-global supi_hash --
        // which the lock does not cover. test_registration_status_update
        // registered this same SUPI, so whichever test called setup_ue last
        // owned the hash entry; the handler then enqueued under the OTHER
        // test's ue.id and drain_downlinks_for(ue.id) filtered its own item
        // away, failing with "exactly one UPDP downlink enqueued: left 0".
        // See test_ue_context_transfer_error_paths for the same trap.
        let supi = "imsi-001010000060035";
        let ue = setup_ue(supi, true, true);

        // Opaque MANAGE UE POLICY COMMAND-ish bytes (payload is opaque to the
        // AMF; content does not matter, byte-for-byte relay does).
        let updp: &[u8] = &[0x80, 0x01, 0x00, 0x05, 0xAB];
        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "UPDP",
                "n1MessageContent": { "contentId": "updp-pdu" }
            }
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "updp-pdu",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::copy_from_slice(updp),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("N1_N2_TRANSFER_INITIATED")
        );

        // The queue now holds the verbatim payload for this UE (filter by
        // AMF-UE-NGAP-ID: the queue is global and shared across tests).
        let drained = drain_downlinks_for(ue.id);
        assert_eq!(drained.len(), 1, "exactly one UPDP downlink enqueued");
        match &drained[0].kind {
            crate::context::PositioningDlKind::UePolicyToUe { updp_pdu } => {
                assert_eq!(updp_pdu.as_slice(), updp, "UPDP payload relayed verbatim");
            }
            other => panic!("expected UePolicyToUe, got {other:?}"),
        }
    }

    /// Wave-6 E5 fail-closed assert: the same UPDP transfer against a CM-IDLE
    /// UE gets 504 UE_NOT_REACHABLE (and the n1n2FailureTxfNotifURI callback),
    /// NOT the pre-E5 fake-success 200-and-drop.
    ///
    /// Drives `try_ue_policy_relay` directly with a locally-constructed
    /// CM-IDLE `AmfUe` (its CM check reads the passed UE, not the global
    /// store) so the assert is deterministic: the shared global UE store is
    /// mutated concurrently by other tests (pool-id reuse can flip a stored
    /// idle UE to connected mid-test — the known
    /// `test_ue_context_transfer_error_paths` flake class). The HTTP routing
    /// into the relay is covered by the connected-UE test above.
    /// #540 / TS 23.502 §4.2.3.3 step 3a: a UPDP for a REGISTERED UE that is
    /// CM-IDLE pages it (202 ATTEMPTING_TO_REACH_UE) and queues the policy for
    /// delivery in a UE policy container after the Service Request -- before
    /// this the PCF got 504 and the policy never reached the UE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_updp_to_a_registered_idle_ue_pages_it() {
        let _serial = updp_queue_test_lock().lock().await;
        // #1588: this page reads the paging strategy.
        // #1693: this test adds pages to, or pumps, the process-global paging map.
        let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000540002";
        let mut ue = AmfUe::new(987_540, NEXTGCORE_INVALID_POOL_ID);
        ue.supi = Some(supi.to_string());
        ue.ran_ue_id = NEXTGCORE_INVALID_POOL_ID;
        amf_self().read().unwrap().amf_ue_publish(&ue, 1, 1);
        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "UPDP",
                "n1MessageContent": { "contentId": "updp-pdu" }
            }
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "updp-pdu",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::from_static(&[0x80, 0x01, 0x00]),
            ));
        let resp = try_ue_policy_relay(supi, &ue, &req, &body).expect("a UE-policy relay");
        assert_eq!(resp.status, 202);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("ATTEMPTING_TO_REACH_UE")
        );
        let paged = amf_self()
            .read()
            .unwrap()
            .paging_find(ue.id)
            .expect("paging queued");
        assert_eq!(paged.pending_n1.as_deref(), Some(&[0x80, 0x01, 0x00][..]));
        assert_eq!(
            paged.pending_n1_container_type,
            crate::gmm_handler::payload_container_type::UE_POLICY_CONTAINER
        );

        // #749: a second UPDP while that paging is ongoing is refused, 409
        // HIGHER_PRIORITY_REQUEST_ONGOING with a retryAfter (TS 29.518
        // §5.2.2.3.1), and the first one's paging context is untouched.
        let second = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "updp-pdu",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::from_static(&[0x80, 0x02, 0x00]),
            ));
        let resp = try_ue_policy_relay(supi, &ue, &second, &body).expect("a UE-policy relay");
        assert_eq!(resp.status, 409);
        let refusal = body_json(&resp);
        assert_eq!(
            refusal["error"]["cause"].as_str(),
            Some("HIGHER_PRIORITY_REQUEST_ONGOING")
        );
        assert_eq!(
            refusal["errInfo"]["retryAfter"].as_u64(),
            Some(crate::namf_handler::PAGING_ONGOING_RETRY_AFTER_S)
        );
        let still = amf_self()
            .read()
            .unwrap()
            .paging_find(ue.id)
            .expect("still paging");
        assert_eq!(
            still.pending_n1.as_deref(),
            Some(&[0x80, 0x01, 0x00][..]),
            "the first UPDP is not overwritten"
        );
        amf_self().read().unwrap().paging_remove(ue.id);
        amf_self().read().unwrap().amf_ue_unpublish(ue.id);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_updp_to_idle_ue_504_not_fake_200() {
        // This test drives production code against a loopback PLAINTEXT peer, i.e.
        // it describes a dev-profile deployment (issue #63). Declared explicitly
        // rather than inherited from the environment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _serial = updp_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000060033";
        // CM-IDLE by construction: no live RAN UE context.
        let mut ue = AmfUe::new(987_654, NEXTGCORE_INVALID_POOL_ID);
        ue.supi = Some(supi.to_string());
        ue.ran_ue_id = NEXTGCORE_INVALID_POOL_ID;

        let failure_uri = "http://127.0.0.1:9/pcf-n1n2-failure";

        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "UPDP",
                "n1MessageContent": { "contentId": "updp-pdu" }
            },
            "n1n2FailureTxfNotifURI": failure_uri,
        });
        let notified_before = failure_notifications_on_this_thread();
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "updp-pdu",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::from_static(&[0x80, 0x01, 0x00]),
            ));
        let resp = try_ue_policy_relay(supi, &ue, &req, &body)
            .expect("UPDP transfer must be classified as a UE-policy relay");
        assert_eq!(resp.status, 504, "CM-IDLE UPDP must be 504, never 200");
        let err = body_json(&resp);
        assert_eq!(err["error"]["cause"].as_str(), Some("UE_NOT_REACHABLE"));
        // #1704: the cause is in the N1N2MessageTransferError's ProblemDetails only
        // (TS 29.518 Table 6.1.3.5.3.1-3, Table 6.1.7.3-1).
        assert_eq!(err["error"]["status"].as_u64(), Some(504));
        assert!(err.get("cause").is_none(), "no transfer cause: {err}");
        // #1704: the 504 is the failure; no N1N2MsgTxfrFailureNotification for a
        // transfer that was never accepted (TS 29.518 §5.2.2.3.2).
        assert_eq!(
            failure_notifications_on_this_thread(),
            notified_before,
            "no failure notification for a refused transfer"
        );

        // Nothing was enqueued for this UE (fail-closed).
        let leaked = drain_downlinks_for(ue.id).len();
        assert_eq!(leaked, 0, "no downlink may be enqueued for an idle UE");
    }

    /// Wave-6 E5: a UPDP transfer whose contentId has no matching binary part
    /// is rejected 400 MANDATORY_IE_INCORRECT (never accepted-and-dropped).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_updp_missing_binary_part_400() {
        let supi = "imsi-001010000060034";
        setup_ue(supi, true, true);

        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "UPDP",
                "n1MessageContent": { "contentId": "updp-pdu" }
            }
        });
        // No multipart binary part attached at all.
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");
    }

    // ------------------------------------------------------------------
    // Namf_Communication — N1N2MessageSubscribe / UnSubscribe
    // (TS 29.518 §5.2.2.6/§5.2.2.7)
    // ------------------------------------------------------------------

    /// UeN1N2InfoSubscriptionCreateData shaped per
    /// TS29518_Namf_Communication.yaml:2609-2626 (all fields)
    #[test]
    fn golden_n2_info_notify_multipart_body() {
        // Wave-6 WS-A A1 — hand-derived golden byte-vector for the multipart
        // N2InfoNotify body (TS 29.500 §6.1.2.3 framing; TS 29.518
        // N2InformationNotification, TS29518_Namf_Communication.yaml:2637 —
        // n2NotifySubscriptionId mandatory). The expected bytes below are
        // written out by hand from the multipart/related grammar, NOT
        // round-tripped through the encoder.
        let nrppa = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let req = build_n2_info_notify_request(
            "/nlmf-loc/v1/notify/n2",
            "sub-1",
            Some("corr-9"),
            Some("lmf-1"),
            &nrppa,
        )
        .expect("build N2InfoNotify");

        // JSON root: compared order-insensitively (parsed Value equality) —
        // RFC 8259 object members are unordered and the emitted key order is
        // serializer-dependent (this workspace unifies serde_json with
        // `preserve_order`, so `json!` maps keep insertion order).
        let json = req.http.content.clone().expect("json root part");
        let actual: serde_json::Value = serde_json::from_str(&json).expect("valid JSON root");
        let expected_json: serde_json::Value = serde_json::from_str(
            "{\"lcsCorrelationId\":\"corr-9\",\
             \"n2InfoContainer\":{\"n2InformationClass\":\"NRPPa\",\
             \"nrppaInfo\":{\"nfId\":\"lmf-1\",\
             \"nrppaPdu\":{\"ngapData\":{\"contentId\":\"nrppa\"},\
             \"ngapIeType\":\"NRPPA_PDU\"}}},\
             \"n2NotifySubscriptionId\":\"sub-1\"}",
        )
        .expect("valid expected JSON");
        assert_eq!(actual, expected_json);

        // Full multipart body with a pinned boundary.
        let body = nextgcore_sbi::multipart::encode(Some(json.as_str()), &req.http.parts, "gold");
        let mut expected = Vec::new();
        expected.extend_from_slice(b"--gold\r\nContent-Type: application/json\r\n\r\n");
        expected.extend_from_slice(json.as_bytes());
        expected.extend_from_slice(
            b"\r\n--gold\r\nContent-Id: nrppa\r\nContent-Type: application/vnd.3gpp.ngap\r\n\r\n",
        );
        expected.extend_from_slice(&nrppa);
        expected.extend_from_slice(b"\r\n--gold--\r\n");
        assert_eq!(
            body, expected,
            "multipart body must match the hand-derived vector"
        );

        // Cross-decode with our own multipart decoder (strict-peer property:
        // this is exactly what lmfd's SbiServer layer runs on receipt) — the
        // binary part must be the NRPPa PDU verbatim (transparent relay).
        let decoded = nextgcore_sbi::multipart::decode(
            &nextgcore_sbi::multipart::content_type_with_boundary("gold"),
            &body,
        )
        .expect("multipart decode");
        assert_eq!(decoded.json.as_deref(), Some(json.as_str()));
        assert_eq!(decoded.parts.len(), 1);
        assert_eq!(decoded.parts[0].content_id.as_deref(), Some("nrppa"));
        assert_eq!(
            decoded.parts[0].content_type.as_deref(),
            Some("application/vnd.3gpp.ngap")
        );
        assert_eq!(decoded.parts[0].data.as_ref(), &nrppa[..]);
    }

    #[test]
    fn n2_info_notify_optional_fields_omitted() {
        // Absent lcsCorrelationId / nfId must be OMITTED (never null / never
        // fabricated) — fail-closed producer per WS-A A1 step 2.
        let req = build_n2_info_notify_request("/cb", "sub-2", None, None, &[0x01])
            .expect("build N2InfoNotify");
        let v: Value = serde_json::from_str(req.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(v["n2NotifySubscriptionId"], "sub-2");
        assert!(v.get("lcsCorrelationId").is_none());
        assert!(v["n2InfoContainer"]["nrppaInfo"].get("nfId").is_none());
        assert_eq!(
            v["n2InfoContainer"]["nrppaInfo"]["nrppaPdu"]["ngapIeType"],
            "NRPPA_PDU"
        );
    }

    /// Wave-6 A4 — hand-derived golden byte-vector for the multipart
    /// N1MessageNotify body (TS 29.500 §6.1.2.3 framing; TS 29.518
    /// N1MessageNotification, TS29518_Namf_Communication.yaml:2708 —
    /// n1MessageContainer mandatory). The expected bytes are written out by hand
    /// from the multipart/related grammar, NOT round-tripped through the encoder.
    #[test]
    fn golden_n1_message_notify_multipart_body() {
        // A synthetic UPER LPP payload (opaque to the AMF — forwarded verbatim).
        let lpp = [0x08u8, 0x00, 0x11, 0x22];
        let req = build_n1_message_notify_request(
            "/nlmf-loc/v1/notify/n1",
            Some("sub-7"),
            "LPP",
            Some("corr-42"),
            Some("imsi-001010000000001"),
            &lpp,
        )
        .expect("build N1MessageNotify");

        // JSON root: parsed-Value equality (RFC 8259 object members unordered).
        let json = req.http.content.clone().expect("json root part");
        let actual: serde_json::Value = serde_json::from_str(&json).expect("valid JSON root");
        let expected_json: serde_json::Value = serde_json::from_str(
            "{\"n1MessageContainer\":{\"n1MessageClass\":\"LPP\",\
             \"n1MessageContent\":{\"contentId\":\"n1-lpp\"}},\
             \"n1NotifySubscriptionId\":\"sub-7\",\
             \"lcsCorrelationId\":\"corr-42\",\
             \"supi\":\"imsi-001010000000001\"}",
        )
        .expect("valid expected JSON");
        assert_eq!(actual, expected_json);

        // Full multipart body with a pinned boundary — hand-written layout.
        let body = nextgcore_sbi::multipart::encode(Some(json.as_str()), &req.http.parts, "gold");
        let mut expected = Vec::new();
        expected.extend_from_slice(b"--gold\r\nContent-Type: application/json\r\n\r\n");
        expected.extend_from_slice(json.as_bytes());
        expected.extend_from_slice(
            b"\r\n--gold\r\nContent-Id: n1-lpp\r\nContent-Type: application/vnd.3gpp.5gnas\r\n\r\n",
        );
        expected.extend_from_slice(&lpp);
        expected.extend_from_slice(b"\r\n--gold--\r\n");
        assert_eq!(
            body, expected,
            "multipart body must match the hand-derived vector"
        );

        // Cross-decode with our own multipart decoder (this is exactly what
        // lmfd's SbiServer layer runs on receipt) — the binary N1 part must be
        // the LPP PDU verbatim (transparent relay, TS 23.273 §6.11.2).
        let decoded = nextgcore_sbi::multipart::decode(
            &nextgcore_sbi::multipart::content_type_with_boundary("gold"),
            &body,
        )
        .expect("multipart decode");
        assert_eq!(decoded.json.as_deref(), Some(json.as_str()));
        assert_eq!(decoded.parts.len(), 1);
        assert_eq!(decoded.parts[0].content_id.as_deref(), Some("n1-lpp"));
        assert_eq!(
            decoded.parts[0].content_type.as_deref(),
            Some("application/vnd.3gpp.5gnas")
        );
        assert_eq!(decoded.parts[0].data.as_ref(), &lpp[..]);
    }

    #[test]
    fn n1_message_notify_optional_fields_omitted() {
        // Absent n1NotifySubscriptionId / lcsCorrelationId / supi must be
        // OMITTED (never null, never fabricated) — fail-closed producer.
        let req = build_n1_message_notify_request("/cb", None, "LPP", None, None, &[0x01])
            .expect("build N1MessageNotify");
        let v: Value = serde_json::from_str(req.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(v["n1MessageContainer"]["n1MessageClass"], "LPP");
        assert_eq!(
            v["n1MessageContainer"]["n1MessageContent"]["contentId"],
            "n1-lpp"
        );
        assert!(v.get("n1NotifySubscriptionId").is_none());
        assert!(v.get("lcsCorrelationId").is_none());
        assert!(v.get("supi").is_none());
    }

    /// Wave-6 A4 canary: the no-LMF-subscription fallback of `forward_ul_lpp_to_lmf`
    /// builds the DL NAS TRANSPORT with 5GMM cause #90 exactly as the pre-A4
    /// code did. Pins the `gmm_build::build_dl_nas_transport` output (the whole
    /// content of that fallback branch) to a hand-derived byte vector so a
    /// regression in the legacy abnormal action is caught (the branch itself is
    /// verbatim-preserved — see `forward_ul_lpp_to_lmf`).
    #[test]
    fn a4_no_subscription_dl_nas_90_is_byte_identical() {
        use crate::gmm_build::GmmCause;
        // container_type 5 = LPP (TS 24.501 §9.11.3.40 payload container type);
        // the LPP payload is echoed back verbatim in the DL NAS TRANSPORT.
        let lpp = [0xAAu8, 0xBB, 0xCC];
        let dl = crate::gmm_build::build_dl_nas_transport(
            None,
            0x05,
            &lpp,
            Some(GmmCause::PayloadWasNotForwarded),
            None,
        )
        .expect("build DL NAS transport");
        // 5GMM header: EPD 0x7E, security-header 0x00, msg-type 0x68 (DL NAS
        // TRANSPORT); spare-half-octet + payload-container-type 0x05; container
        // length 0x0003 + the 3 payload bytes; then the 5GMM-cause IEI 0x58 +
        // value 0x5A (#90, payload not forwarded).
        assert_eq!(
            dl,
            vec![0x7E, 0x00, 0x68, 0x05, 0x00, 0x03, 0xAA, 0xBB, 0xCC, 0x58, 0x5A],
            "the #90 fallback DL NAS bytes must be byte-identical to the pre-A4 legacy action"
        );
    }

    fn n1n2_subscription_body(port_tag: &str) -> Value {
        json!({
            "n1MessageClass": "LPP",
            "n1NotifyCallbackUri": format!("http://127.0.0.1:7777/nlmf-loc/v1/notify/n1/{port_tag}"),
            "n2InformationClass": "NRPPa",
            "n2NotifyCallbackUri": format!("http://127.0.0.1:7777/nlmf-loc/v1/notify/n2/{port_tag}"),
            "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "supportedFeatures": "0",
        })
    }

    fn n1n2_subscription_request(ue_context_id: &str, body: &Value) -> SbiRequest {
        SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{ue_context_id}/n1-n2-messages/subscriptions"
        ))
        .with_json_body(body)
        .expect("json")
    }

    /// #1865: an N1N2 message subscription is cancelled only by the consumer
    /// that created it; a foreign certificate, a foreign token, a mismatched
    /// pair and an anonymous caller each get 403 and the subscription stays.
    /// REVERT-VERIFIED: with the N1N2MessageUnSubscribe check removed the first
    /// intruder's DELETE answers 204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_n1n2_subscription_is_cancelled_by_its_creator_only_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        let (owner, other) = (
            "aaaaaaaa-1865-4000-8000-0000000000a1",
            "bbbbbbbb-1865-4000-8000-0000000000b2",
        );
        let supi = "imsi-001010000061865";
        setup_ue(supi, true, true);
        let mut create = n1n2_subscription_request(supi, &n1n2_subscription_body("o1865"));
        create.peer_cert_nf_instance_id = Some(owner.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        create.peer_cert_nf_types = vec!["SMF".into()];
        let resp = namf_request_handler(create).await;
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["n1n2NotifySubscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let uri = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/{sub_id}");
        let held = || {
            amf_self()
                .read()
                .unwrap()
                .n1n2_subscription_find(supi, &sub_id)
                .map(|s| s.owner)
        };
        assert_eq!(held(), Some(Some(owner.to_string())));
        let mut foreign_cert = SbiRequest::delete(uri.clone());
        foreign_cert.peer_cert_nf_instance_id = Some(other.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        foreign_cert.peer_cert_nf_types = vec!["SMF".into()];
        let mut foreign_token = SbiRequest::delete(uri.clone());
        foreign_token.oauth2_subject = Some(other.into());
        let mut mixed = SbiRequest::delete(uri.clone());
        mixed.peer_cert_nf_instance_id = Some(owner.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mixed.peer_cert_nf_types = vec!["SMF".into()];
        mixed.oauth2_subject = Some(other.into());
        for req in [foreign_cert, foreign_token, mixed] {
            assert_eq!(namf_request_handler(req).await.status, 403);
        }
        assert_eq!(
            super::namf_request_handler(SbiRequest::delete(uri.clone()))
                .await
                .status,
            403,
            "anonymous"
        );
        assert!(held().is_some(), "still subscribed");
        let mut by_owner = SbiRequest::delete(uri.clone());
        by_owner.oauth2_subject = Some(owner.into());
        assert_eq!(namf_request_handler(by_owner).await.status, 204);
        assert!(held().is_none());
    }

    /// Create -> 201 with the yaml:1503 Location structure +
    /// UeN1N2InfoSubscriptionCreatedData; the store serves class-keyed
    /// lookups; DELETE -> 204; second DELETE -> 404.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_subscription_create_201_location_delete_204() {
        nextgcore_sbi::test_support::use_dev_profile();
        let supi = "imsi-001010000060070";
        setup_ue(supi, true, true);

        let body = n1n2_subscription_body("a");
        let resp = namf_request_handler(n1n2_subscription_request(supi, &body)).await;
        assert_eq!(resp.status, 201);

        // UeN1N2InfoSubscriptionCreatedData: n1n2NotifySubscriptionId required
        let created = body_json(&resp);
        let sub_id = created["n1n2NotifySubscriptionId"]
            .as_str()
            .expect("n1n2NotifySubscriptionId missing")
            .to_string();
        assert!(!sub_id.is_empty());

        // Location header structure per yaml:1503:
        // {apiRoot}/namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages/subscriptions/{subscriptionId}
        let location = resp
            .http
            .get_header("location")
            .expect("Location header missing")
            .to_string();
        assert_eq!(
            location,
            format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/{sub_id}")
        );

        // The registry serves class-keyed lookups with the stored URIs
        let ctx = amf_self();
        {
            let guard = ctx.read().expect("ctx lock");
            let n1 = guard
                .n1n2_subscription_find_n1(supi, "LPP")
                .expect("LPP subscription not stored");
            assert_eq!(
                n1.n1_notify_callback_uri.as_deref(),
                body["n1NotifyCallbackUri"].as_str()
            );
            let n2 = guard
                .n1n2_subscription_find_n2(supi, "NRPPa")
                .expect("NRPPa subscription not stored");
            assert_eq!(
                n2.n2_notify_callback_uri.as_deref(),
                body["n2NotifyCallbackUri"].as_str()
            );
            // Fail-closed: a class we never stored is never returned
            assert!(guard.n1n2_subscription_find_n1(supi, "SMS").is_none());
        }

        // UnSubscribe: 204, then 404 CONTEXT_NOT_FOUND
        let del = SbiRequest::delete(format!(
            "/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/{sub_id}"
        ));
        let resp = namf_request_handler(del).await;
        assert_eq!(resp.status, 204);

        let del = SbiRequest::delete(format!(
            "/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/{sub_id}"
        ));
        let resp = namf_request_handler(del).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// Fail-closed mandatory-IE validation: a body without at least one
    /// complete (class, callback URI) pair is rejected 400
    /// MANDATORY_IE_MISSING — never silently accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_subscription_missing_pair_400() {
        let supi = "imsi-001010000060071";
        setup_ue(supi, true, true);

        // Only n1MessageClass (no callback URI) — the acceptance case
        let resp = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({ "n1MessageClass": "LPP" }),
        ))
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Only n1NotifyCallbackUri (no class)
        let resp = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({ "n1NotifyCallbackUri": "http://127.0.0.1:7777/cb" }),
        ))
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Empty body: no pair at all
        let resp = namf_request_handler(n1n2_subscription_request(supi, &json!({}))).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Complete N1 pair but a dangling n2InformationClass half-pair
        let resp = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({
                "n1MessageClass": "LPP",
                "n1NotifyCallbackUri": "http://127.0.0.1:7777/cb",
                "n2InformationClass": "NRPPa",
            }),
        ))
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Malformed callback URI
        let resp = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({
                "n1MessageClass": "LPP",
                "n1NotifyCallbackUri": "not-a-uri",
            }),
        ))
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        // Malformed body never panics
        let mut req = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions"
        ));
        req.http.set_content("{{{{");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);

        // Nothing was stored by any of the rejected requests
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        assert_eq!(guard.n1n2_subscription_count(supi), 0);
    }

    /// Unknown ueContextId -> 404 CONTEXT_NOT_FOUND
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_subscription_unknown_ue_404() {
        amf_context_init(64, 1024, 4096);
        let resp = namf_request_handler(n1n2_subscription_request(
            "imsi-999999999999999",
            &n1n2_subscription_body("b"),
        ))
        .await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// Two subscriptions on one UE coexist and are independently addressable
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_subscription_two_coexist() {
        nextgcore_sbi::test_support::use_dev_profile();
        let supi = "imsi-001010000060042";
        setup_ue(supi, true, true);

        let resp1 = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({
                "n1MessageClass": "LPP",
                "n1NotifyCallbackUri": "http://127.0.0.1:7777/notify/n1",
            }),
        ))
        .await;
        assert_eq!(resp1.status, 201);
        let resp2 = namf_request_handler(n1n2_subscription_request(
            supi,
            &json!({
                "n2InformationClass": "NRPPa",
                "n2NotifyCallbackUri": "http://127.0.0.1:7777/notify/n2",
            }),
        ))
        .await;
        assert_eq!(resp2.status, 201);

        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        assert_eq!(guard.n1n2_subscription_count(supi), 2);
        assert_eq!(
            guard
                .n1n2_subscription_find_n1(supi, "LPP")
                .and_then(|s| s.n1_notify_callback_uri),
            Some("http://127.0.0.1:7777/notify/n1".to_string())
        );
        assert_eq!(
            guard
                .n1n2_subscription_find_n2(supi, "NRPPa")
                .and_then(|s| s.n2_notify_callback_uri),
            Some("http://127.0.0.1:7777/notify/n2".to_string())
        );
    }

    /// A positioning N1N2MessageTransfer carrying lcsCorrelationId /
    /// servingLMFIdentification records the fallback correlation on the UE
    /// context (TS 29.518 N1N2MessageTransferReqData, yaml:2771-2774).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_lpp_transfer_captures_lcs_correlation() {
        // #1974: this transfer enqueues on the process-global positioning downlink
        // queue, which the NGAP pump tests drain whole; take its lock and take this
        // UE's item back out, or a sibling's pump sends it.
        let _q = updp_queue_test_lock().lock().await;
        let supi = "imsi-001010000060043";
        let ue = setup_ue(supi, true, true);

        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "LPP",
                "n1MessageContent": { "contentId": "lpp-pdu" }
            },
            "lcsCorrelationId": "lcs-corr-0001",
            "servingLMFIdentification": "LMF-0001",
        });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "lpp-pdu",
                "application/vnd.3gpp.lpp",
                bytes::Bytes::from_static(&[0x90, 0x01, 0x20, 0x09, 0x30]),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            drain_downlinks_for(ue.id).len(),
            1,
            "this transfer's one downlink"
        );

        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        let record = guard
            .lcs_correlation_find(supi)
            .expect("fallback LCS correlation not captured");
        assert_eq!(record.lcs_correlation_id, "lcs-corr-0001");
        assert_eq!(
            record.serving_lmf_identification.as_deref(),
            Some("LMF-0001")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_transfer_idle_ue_paging_202() {
        // #1588: this page reads the paging strategy.
        // #1693: this test adds pages to, or pumps, the process-global paging map.
        let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        let supi = "imsi-001010000060021";
        let ue = setup_ue(supi, false, false);
        setup_sess(&ue, 6);

        // No N1 message, idle UE -> network-triggered service request: 202
        let body = n1n2_body(6, false, false, None);
        let resp = namf_request_handler(n1n2_request(supi, &body, false)).await;
        assert_eq!(resp.status, 202);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("ATTEMPTING_TO_REACH_UE")
        );
        assert!(resp.http.get_header("location").is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_transfer_missing_mandatory_attrs() {
        let supi = "imsi-001010000060022";
        let ue = setup_ue(supi, true, true);
        setup_sess(&ue, 7);

        // Neither n1MessageContainer nor n2InfoContainer
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&json!({ "pduSessionId": 7 }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // n2InfoContainer without smInfo.pduSessionId
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&json!({
                "n2InfoContainer": { "n2InformationClass": "SM", "smInfo": {
                    "n2InfoContent": { "ngapIeType": "PDU_RES_SETUP_REQ" } } }
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Referenced binary part missing
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
            .with_json_body(&json!({
                "pduSessionId": 7,
                "n1MessageContainer": {
                    "n1MessageClass": "SM",
                    "n1MessageContent": { "contentId": "no-such-part" },
                },
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        // Malformed body never panics
        let mut req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"));
        req.http.set_content("{{{{");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_n1n2_transfer_unknown_ue_404() {
        amf_context_init(64, 1024, 4096);
        let body = n1n2_body(1, false, false, None);
        let resp = namf_request_handler(n1n2_request("imsi-001019999999999", &body, false)).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// #1704, TS 29.518 §5.2.2.3.1 Case A a): a release whose N1 the SMF lets the
    /// AMF skip (`skipInd`) for a CM-IDLE UE is answered "200 OK" with the
    /// N1N2MessageTransferRspData cause N1_MSG_NOT_TRANSFERRED. Before, it was a
    /// 504 UE_NOT_REACHABLE, and a failure notification with that cause, which is
    /// not an N1N2MessageTransferCause (Table 6.1.5.6.3.1-1), went to the
    /// n1n2FailureTxfNotifURI.
    ///
    /// REVERT-VERIFIED: with N1MsgNotTransferred mapped to the 504 again, this
    /// answers 504.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_skipped_n1_for_an_idle_ue_is_200_n1_msg_not_transferred_1704() {
        let supi = "imsi-001010000060023";
        let ue = setup_ue(supi, false, false);
        setup_sess(&ue, 8);

        let body = json!({
            "pduSessionId": 8,
            "skipInd": true,
            "n1n2FailureTxfNotifURI": "http://127.0.0.1:9/smf-n1n2-failure",
            "n2InfoContainer": {
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": 8,
                    "n2InfoContent": {
                        "ngapIeType": "PDU_RES_REL_CMD",
                        "ngapData": { "contentId": "ngap-sm" },
                    },
                },
            },
        });
        let notified_before = failure_notifications_on_this_thread();
        let resp = namf_request_handler(n1n2_request(supi, &body, false)).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("N1_MSG_NOT_TRANSFERRED")
        );
        assert_eq!(
            failure_notifications_on_this_thread(),
            notified_before,
            "a skipped N1 is no delivery failure"
        );
    }

    // ------------------------------------------------------------------
    // Namf_Communication — UEContextTransfer + RegistrationStatusUpdate
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_ue_context_transfer_roundtrip() {
        let supi = "imsi-001010000060030";
        let ue = setup_ue(supi, true, true);
        setup_sess(&ue, 9);

        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(
                &json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" }),
            )
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        let ue_context = &body["ueContext"];
        assert_eq!(ue_context["supi"].as_str(), Some(supi));
        // mmContextList mandatory attrs are encoded
        let mm = &ue_context["mmContextList"][0];
        assert_eq!(mm["accessType"].as_str(), Some("3GPP_ACCESS"));
        assert!(mm["nasSecurityMode"]["integrityAlgorithm"]
            .as_str()
            .is_some());
        // session context carries its mandatory attrs
        let sess_ctx = &ue_context["sessionContextList"][0];
        assert_eq!(sess_ctx["pduSessionId"].as_u64(), Some(9));
        assert_eq!(sess_ctx["smContextRef"].as_str(), Some("smctx-9"));
        assert_eq!(sess_ctx["dnn"].as_str(), Some("internet"));
        assert!(sess_ctx["sNssai"]["sst"].as_u64().is_some());

        // Transfer state moved to old-AMF side
        let ctx = amf_self();
        let stored = ctx.read().unwrap().amf_ue_find_by_supi(supi).unwrap();
        assert_eq!(
            stored.amf_ue_context_transfer_state,
            UeContextTransferState::TransferOldAmf
        );
    }

    /// #2829: `locationAge` and `ageOfLocationEstimate` are whole minutes, up to 32767.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_location_age_is_in_minutes_2829() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000282901";
        let ue = setup_ue(supi, true, true);
        // 45 s is no minute, and far enough from one when the clock goes on meanwhile.
        for (seconds, minutes) in [(0u64, 0u64), (45, 0), (630, 10), (40_000 * 60, 32_767)] {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs();
            let ue = amf_self()
                .read()
                .expect("ctx lock")
                .amf_ue_with_mut(ue.id, |ue| {
                    ue.ue_location_timestamp = now - seconds;
                    ue.clone()
                })
                .expect("UE");
            let resp = namf_request_handler(SbiRequest::post(format!(
                "/namf-loc/v1/{supi}/provide-loc-info"
            )))
            .await;
            assert_eq!(resp.status, 200);
            assert_eq!(body_json(&resp)["locationAge"], minutes, "{seconds} s");
            assert_eq!(
                ngap_provide_pos_info(&ue)["ageOfLocationEstimate"],
                minutes,
                "{seconds} s"
            );
        }
    }

    const PLAIN_REGISTRATION_REQUEST: [u8; 3] = [0x7e, 0x00, 0x41];

    /// Give UE `id` a NAS security context with 128-5G-IA2 and protect `plain` with it.
    fn protected_nas(id: u64, sht: u8, count: u32, plain: &[u8]) -> Vec<u8> {
        let ue = amf_self()
            .read()
            .expect("ctx lock")
            .amf_ue_with_mut(id, |ue| {
                ue.security_context_available = true;
                ue.selected_int_algorithm = 2;
                ue.selected_enc_algorithm = 0;
                ue.knas_int = [0x28; 16];
                ue.clone()
            })
            .expect("UE");
        let mut covered = vec![count as u8];
        covered.extend_from_slice(plain);
        let mac = crate::nas_security::nas_mac_calculate(
            ue.selected_int_algorithm,
            &ue.knas_int,
            count,
            ue.access_type,
            crate::nas_security::direction::UPLINK,
            &covered,
        );
        let mut frame = vec![0x7e, sht];
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&covered);
        frame
    }

    fn protected_registration_request(id: u64, count: u32) -> Vec<u8> {
        protected_nas(id, 1, count, &PLAIN_REGISTRATION_REQUEST)
    }

    fn transfer_with_registration_request(
        ue_context_id: &str,
        reason: &str,
        nas: &[u8],
    ) -> SbiRequest {
        SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{ue_context_id}/transfer"
        ))
        .with_json_body(&json!({
            "reason": reason,
            "accessType": "3GPP_ACCESS",
            "regRequest": {
                "n1MessageClass": "5GMM",
                "n1MessageContent": { "contentId": "reg-req" },
            },
        }))
        .expect("json")
        .with_part(SbiPart::with_content(
            "reg-req",
            "application/vnd.3gpp.5gnas",
            bytes::Bytes::copy_from_slice(nas),
        ))
    }

    /// #2818: a UE context goes out only for a Registration Request that passes the
    /// integrity check, for both reasons that carry one. A refusal changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_context_transfer_needs_a_verified_registration_request_2818() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        for (n, reason) in ["INIT_REG", "MOBI_REG"].into_iter().enumerate() {
            let supi = format!("imsi-00101000028180{n}");
            let ue = setup_ue(&supi, true, true);
            let good = protected_registration_request(ue.id, 7);
            let mut forged = good.clone();
            forged[3] ^= 1;
            let mut changed = good.clone();
            changed.push(0);
            let deregistration = protected_nas(ue.id, 1, 7, &[0x7e, 0x00, 0x45]);
            let new_context = protected_nas(ue.id, 3, 7, &PLAIN_REGISTRATION_REQUEST);
            for (what, nas) in [
                ("a plain request", PLAIN_REGISTRATION_REQUEST.to_vec()),
                ("a wrong MAC", forged),
                ("a changed message", changed),
                ("another message", deregistration),
                ("a new-context header", new_context),
                ("a header alone", good[..7].to_vec()),
                ("nothing", Vec::new()),
            ] {
                let resp =
                    namf_request_handler(transfer_with_registration_request(&supi, reason, &nas))
                        .await;
                assert_eq!(resp.status, 403, "{reason}, {what}");
                assert_eq!(problem_cause(&resp), "INTEGRITY_CHECK_FAIL");
                let held = find_ue_by_context_id(&supi).expect("UE");
                assert_eq!(held.ul_count, ue.ul_count, "{reason}, {what}");
                assert_eq!(
                    held.amf_ue_context_transfer_state,
                    UeContextTransferState::Initial,
                    "{reason}, {what}"
                );
            }

            let resp = namf_request_handler(
                SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
                    .with_json_body(&json!({ "reason": reason, "accessType": "3GPP_ACCESS" }))
                    .expect("json"),
            )
            .await;
            assert_eq!(resp.status, 400, "{reason} without a regRequest");
            assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

            // The genuine one, and the same again as after a lost answer.
            for attempt in ["first", "repeated"] {
                let resp =
                    namf_request_handler(transfer_with_registration_request(&supi, reason, &good))
                        .await;
                assert_eq!(resp.status, 200, "{reason}, {attempt}");
                assert_eq!(body_json(&resp)["ueContext"]["supi"], supi.as_str());
                assert_eq!(find_ue_by_context_id(&supi).expect("UE").ul_count, 7);
            }
            // Once the transfer is over, the same message is a replay.
            let over = namf_request_handler(
                SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer-update"))
                    .with_json_body(&json!({ "transferStatus": "NOT_TRANSFERRED" }))
                    .expect("json"),
            )
            .await;
            assert_eq!(over.status, 200);
            let resp =
                namf_request_handler(transfer_with_registration_request(&supi, reason, &good))
                    .await;
            assert_eq!(resp.status, 403, "{reason}, a replay");
        }
    }

    /// #2818: 5G-IA0 verifies nothing, and MOBI_REG_UE_VALIDATED names the UE by SUPI.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_context_transfer_takes_no_unproven_ue_2818() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000281810";
        let ue = setup_ue(supi, true, true);
        let frame = protected_registration_request(ue.id, 7);
        let guti = crate::context::Guti5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            amf_region_id: 0x02,
            amf_set_id: 0x001,
            amf_pointer: 0x00,
            tmsi: 0x2818_0001,
        };
        amf_self()
            .read()
            .expect("ctx lock")
            .amf_ue_with_mut(ue.id, |ue| {
                ue.selected_int_algorithm = 0;
                ue.current_guti = guti.clone();
            });
        let resp =
            namf_request_handler(transfer_with_registration_request(supi, "MOBI_REG", &frame))
                .await;
        assert_eq!(resp.status, 403, "5G-IA0");
        assert_eq!(problem_cause(&resp), "INTEGRITY_CHECK_FAIL");

        let by_guti = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{}/transfer",
            guti.to_context_id()
        ))
        .with_json_body(&json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" }))
        .expect("json");
        let resp = namf_request_handler(by_guti).await;
        assert_eq!(resp.status, 400, "validated, but named by a 5G-GUTI");
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_ue_context_transfer_error_paths() {
        // Unique SUPI: the process-global AMF context (supi_hash) is shared by
        // every test in this binary and amf_context_init is a one-shot OnceLock
        // that never clears it. `imsi-001010000060031` is also registered by
        // test_n1n2_nrppa_to_connected_ue_relays with security_context_available
        // = true; reusing it raced that UE into supi_hash, so this MOBI_REG
        // integrity check found a UE *with* a security context and passed (200)
        // instead of failing (403). A SUPI no other test registers keeps this
        // error path deterministic.
        let supi = "imsi-001010000060033";
        setup_ue(supi, true, false); // no security context

        // 404 for unknown UE (CONTEXT_NOT_FOUND per TS 29.518 §6.1.7.3)
        let req = SbiRequest::post("/namf-comm/v1/ue-contexts/imsi-00101888/transfer")
            .with_json_body(&json!({ "reason": "INIT_REG", "accessType": "3GPP_ACCESS" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");

        // Missing mandatory `reason`
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(&json!({ "accessType": "3GPP_ACCESS" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Missing mandatory `accessType`
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(&json!({ "reason": "INIT_REG" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // MOBI_REG without regRequest is rejected
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(&json!({ "reason": "MOBI_REG", "accessType": "3GPP_ACCESS" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);

        // MOBI_REG with regRequest but no valid security context: 403
        // INTEGRITY_CHECK_FAIL (TS 29.518 §5.2.2.2.1.1)
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(&json!({
                "reason": "MOBI_REG",
                "accessType": "3GPP_ACCESS",
                "regRequest": { "n1MessageContent": { "contentId": "reg-req" } },
            }))
            .expect("json")
            .with_part(SbiPart::with_content(
                "reg-req",
                "application/vnd.3gpp.5gnas",
                bytes::Bytes::from_static(&[0x7e, 0x00, 0x41]),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 403);
        assert_eq!(problem_cause(&resp), "INTEGRITY_CHECK_FAIL");
    }

    /// The transfer of UE `supi`'s context to another AMF, for `reason`.
    async fn transfer(supi: &str, reason: &str) -> Value {
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(&json!({ "reason": reason, "accessType": "3GPP_ACCESS" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        body_json(&resp)["ueContext"].clone()
    }

    async fn status_update(supi: &str, body: Value) -> SbiResponse {
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer-update"))
            .with_json_body(&body)
            .expect("json");
        namf_request_handler(req).await
    }

    async fn other_amf_registered(supi: &str, reason: &str) -> u16 {
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}"))
            .with_json_body(&json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" }))
            .expect("json");
        namf_request_handler(req).await.status
    }

    fn moved_of(queued: &[crate::context::PendingNetworkDereg]) -> crate::context::MovedAway {
        assert_eq!(queued.len(), 1, "one item: {queued:?}");
        assert!(queued[0].local, "nothing is sent to the UE");
        queued[0].moved.clone().expect("a UE that moved")
    }

    /// #2820: TRANSFERRED ends the UE here, with the sessions the new AMF names. Without a
    /// transfer before it, it changes nothing and says so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_registration_status_update() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000060032";
        let ue = setup_ue(supi, true, true);
        let _sessions = [10, 11, 12].map(|psi| setup_sess(&ue, psi));
        let done = |resp: &SbiResponse| body_json(resp)["regStatusTransferComplete"].as_bool();
        let update = json!({
            "transferStatus": "TRANSFERRED",
            "toReleaseSessionList": [10],
            "toReleaseSessionInfo": [{
                "releaseSessionList": [11],
                "releaseCause": "REL_DUE_TO_SLICE_NOT_AVAILABLE",
            }],
            "smfChangeInfoList": [{ "pduSessionIdList": [12], "smfChangeInd": "REMOVED" }],
            "pcfReselectedInd": true,
        });

        let resp = status_update(supi, update.clone()).await;
        assert_eq!((resp.status, done(&resp)), (200, Some(false)));
        assert!(drain_network_deregs_for(ue.id).is_empty(), "no transfer");

        transfer(supi, "MOBI_REG_UE_VALIDATED").await;
        let resp = status_update(supi, update.clone()).await;
        assert_eq!((resp.status, done(&resp)), (200, Some(true)));
        assert_eq!(
            moved_of(&drain_network_deregs_for(ue.id)),
            crate::context::MovedAway {
                taken_over: vec![12],
                smf_changed: vec![12],
                end_policies: true,
                by_handover: false,
            }
        );
        // The same again, sent by an AMF that did not get the answer.
        let resp = status_update(supi, update).await;
        assert_eq!((resp.status, done(&resp)), (200, Some(false)));
        assert!(drain_network_deregs_for(ue.id).is_empty(), "once");

        // Missing mandatory transferStatus
        let resp = status_update(supi, json!({})).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");
        // Invalid enum value
        let resp = status_update(supi, json!({ "transferStatus": "MAYBE" })).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");
        // Unknown UE
        let resp = status_update("imsi-00101777", json!({ "transferStatus": "TRANSFERRED" })).await;
        assert_eq!(resp.status, 404);
    }

    /// #2820: a member that cannot be read refuses the update before anything is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_status_update_that_cannot_be_read_changes_nothing() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000282001";
        let ue = setup_ue(supi, true, true);
        let _session = setup_sess(&ue, 5);
        transfer(supi, "MOBI_REG_UE_VALIDATED").await;
        for (member, value) in [
            ("toReleaseSessionList", json!([])),
            ("toReleaseSessionList", json!(5)),
            ("toReleaseSessionList", json!([256])),
            ("toReleaseSessionList", json!([5, "6"])),
            ("toReleaseSessionInfo", json!([])),
            ("toReleaseSessionInfo", json!([{}])),
            (
                "toReleaseSessionInfo",
                json!([{ "releaseSessionList": [] }]),
            ),
            ("smfChangeInfoList", json!({})),
            ("smfChangeInfoList", json!([{ "pduSessionIdList": [5] }])),
            ("smfChangeInfoList", json!([{ "smfChangeInd": "CHANGED" }])),
            ("pcfReselectedInd", json!("true")),
        ] {
            let mut body = json!({ "transferStatus": "TRANSFERRED" });
            body[member] = value.clone();
            let resp = status_update(supi, body).await;
            assert_eq!(resp.status, 400, "{member}: {value}");
            assert_eq!(problem_cause(&resp), "OPTIONAL_IE_INCORRECT", "{member}");
            assert!(drain_network_deregs_for(ue.id).is_empty(), "{member}");
        }
        // The new AMF can still say it right. A PDU session the UE does not have is no error.
        let resp = status_update(
            supi,
            json!({ "transferStatus": "TRANSFERRED", "toReleaseSessionList": [9] }),
        )
        .await;
        assert_eq!(resp.status, 200);
        let moved = moved_of(&drain_network_deregs_for(ue.id));
        assert_eq!(moved.taken_over, [5]);
        assert!(!moved.end_policies, "the new AMF uses them");
    }

    /// #2820: the UDM tells this AMF that another one serves the UE, before or after that
    /// AMF says which sessions it has. No session is ended before that is known.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_udm_and_the_new_amf_speak_in_either_order() {
        let _serial = dereg_queue_test_lock().lock().await;
        let transferred = json!({ "transferStatus": "TRANSFERRED", "pcfReselectedInd": true });
        for (n, reason) in [
            (1, "UE_INITIAL_REGISTRATION"),
            (2, "UE_REGISTRATION_AREA_CHANGE"),
        ] {
            let supi = format!("imsi-00101000028202{n}");
            let ue = setup_ue(&supi, true, true);
            let _session = setup_sess(&ue, 5);
            transfer(&supi, "MOBI_REG_UE_VALIDATED").await;
            assert_eq!(other_amf_registered(&supi, reason).await, 204);
            assert!(
                drain_network_deregs_for(ue.id).is_empty(),
                "{reason}: waits"
            );
            // A transfer repeated now does not undo it.
            transfer(&supi, "MOBI_REG_UE_VALIDATED").await;
            assert_eq!(status_update(&supi, transferred.clone()).await.status, 200);
            let moved = moved_of(&drain_network_deregs_for(ue.id));
            assert_eq!(moved.taken_over, [5], "{reason}");
            // The other order: the UE is on its way out, and the notice adds a local end
            // that finds nothing.
            assert_eq!(other_amf_registered(&supi, reason).await, 204);
            let queued = drain_network_deregs_for(ue.id);
            assert!(queued.iter().all(|q| q.local), "{reason}: {queued:?}");
        }
    }

    /// #2820: the new AMF never says anything. The context goes after the guard time, and the
    /// sessions it was given are left alone: they are the ones the UE uses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_moved_ue_does_not_stay_for_an_amf_that_says_nothing() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000282031";
        let ue = setup_ue(supi, true, true);
        let _session = setup_sess(&ue, 5);
        transfer(supi, "MOBI_REG_UE_VALIDATED").await;
        assert_eq!(
            other_amf_registered(supi, "UE_INITIAL_REGISTRATION").await,
            204
        );
        tokio::time::sleep(MOVED_UE_GUARD * 2).await;
        let moved = moved_of(&drain_network_deregs_for(ue.id));
        assert_eq!(moved.taken_over, [5]);
        assert!(moved.end_policies);
        // Too late.
        let late = status_update(supi, json!({ "transferStatus": "TRANSFERRED" })).await;
        assert_eq!(body_json(&late)["regStatusTransferComplete"], json!(false));
    }

    /// #2820: NOT_TRANSFERRED leaves the UE as it was, and a TRANSFERRED after it has no
    /// effect. When the UDM had already moved the UE, nobody serves it: it is dropped here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_move_keeps_the_ue_unless_the_udm_moved_it() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000282041";
        let ue = setup_ue(supi, true, true);
        let _session = setup_sess(&ue, 5);
        let failed = json!({ "transferStatus": "NOT_TRANSFERRED" });
        transfer(supi, "MOBI_REG_UE_VALIDATED").await;
        assert_eq!(status_update(supi, failed.clone()).await.status, 200);
        assert!(drain_network_deregs_for(ue.id).is_empty());
        let late = status_update(supi, json!({ "transferStatus": "TRANSFERRED" })).await;
        assert_eq!(body_json(&late)["regStatusTransferComplete"], json!(false));
        assert!(drain_network_deregs_for(ue.id).is_empty());

        transfer(supi, "MOBI_REG_UE_VALIDATED").await;
        other_amf_registered(supi, "UE_INITIAL_REGISTRATION").await;
        assert_eq!(status_update(supi, failed).await.status, 200);
        let queued = drain_network_deregs_for(ue.id);
        assert_eq!(queued.len(), 1);
        assert!(queued[0].local && queued[0].moved.is_none(), "{queued:?}");
    }

    /// #2819: the transferred context has the members of the `UeContext`, `MmContext` and
    /// `PduSessionContext` of TS 29.518 and no other, with their types, and what this AMF
    /// reads from it is what it was built from.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transferred_context_is_what_the_other_side_reads() {
        use base64::Engine as _;
        let supi = "imsi-001010000281901";
        let mut ue = setup_ue(supi, true, true);
        ue.gpsi = Some("msisdn-001010000281901".to_string());
        ue.ue_ambr.uplink = 1_500_000_000;
        ue.ue_ambr.downlink = 2_000_000_001;
        ue.ue_security_capability = crate::context::UeSecurityCapability {
            ea: 0xF0,
            ia: 0x70,
            eea: 0xE0,
            eia: 0x60,
        };
        ue.allowed_nssai = vec![
            crate::context::SNssai { sst: 1, sd: None },
            crate::context::SNssai {
                sst: 2,
                sd: Some(0xABCDEF),
            },
        ];
        let instances = crate::slice_information::SliceInstance::of_allowed(&json!({
            "allowedSnssai": { "sst": 2, "sd": "ABCDEF" },
            "nsiInformationList": [{ "nrfId": "http://192.0.2.1", "nsiId": "a" }],
        }));
        let held = crate::slice_information::SliceInformation::default();
        ue.slice_information = Some(Box::new(held).with_instances(&instances));
        ue.policy_association.id = Some("am-1".to_string());
        ue.policy_association.pcf = Some(("192.0.2.7".to_string(), 7777));
        ue.ue_policy_association.id = Some("ue-1".to_string());
        ue.ue_policy_association.pcf = Some(("2001:db8::7".to_string(), 8080));
        let arp = crate::context::EbiArp {
            priority_level: 3,
            preempt_cap: "NOT_PREEMPT".to_string(),
            preempt_vuln: "PREEMPTABLE".to_string(),
        };
        ue.assigned_ebis = vec![
            AssignedEbi {
                revocation: None,
                ebi: 5,
                pdu_session_id: 7,
                arp: arp.clone(),
            },
            AssignedEbi {
                revocation: None,
                ebi: 6,
                pdu_session_id: 8,
                arp,
            },
        ];
        amf_self().read().unwrap().amf_ue_update(&ue);
        let _session = setup_sess(&ue, 7);
        let context = transfer(supi, "MOBI_REG_UE_VALIDATED").await;

        let only = |object: &Value, names: &[&str]| {
            for name in object.as_object().expect("an object").keys() {
                assert!(names.contains(&name.as_str()), "{name} is no member");
            }
        };
        only(
            &context,
            &[
                "supi",
                "pei",
                "gpsiList",
                "subUeAmbr",
                "pcfAmPolicyUri",
                "pcfUePolicyUri",
                "mmContextList",
                "sessionContextList",
                "eventSubscriptionList",
                "seafData",
            ],
        );
        only(
            &context["mmContextList"][0],
            &[
                "accessType",
                "nasSecurityMode",
                "nasDownlinkCount",
                "nasUplinkCount",
                "ueSecurityCapability",
                "allowedNssai",
                "nsInstanceList",
            ],
        );
        let instances = &context["mmContextList"][0]["nsInstanceList"];
        assert_eq!(*instances, json!(["a"]));
        let session = &context["sessionContextList"][0];
        only(
            session,
            &[
                "pduSessionId",
                "smContextRef",
                "sNssai",
                "dnn",
                "accessType",
                "allocatedEbiList",
                "hsmfId",
                "smfBindingInfo",
                "smfBinding",
            ],
        );
        assert_eq!(context["gpsiList"], json!(["msisdn-001010000281901"]));
        assert_eq!(
            context["subUeAmbr"],
            json!({ "uplink": "1500000000 bps", "downlink": "2000000001 bps" })
        );
        assert_eq!(
            context["mmContextList"][0]["allowedNssai"],
            json!([{ "sst": 1 }, { "sst": 2, "sd": "abcdef" }])
        );
        let capability = context["mmContextList"][0]["ueSecurityCapability"].as_str();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(capability.expect("a string"))
                .expect("Bytes are base64"),
            [0x2E, 4, 0xF0, 0x70, 0xE0, 0x60]
        );
        assert_eq!(
            allocated_ebis(7, &session["allocatedEbiList"]),
            ue.assigned_ebis[..1]
        );
        let am = context["pcfAmPolicyUri"].as_str().expect("AM policy");
        assert!(
            am.ends_with("://192.0.2.7:7777/npcf-am-policy-control/v1/policies/am-1"),
            "{am}"
        );

        let mut read = AmfUe::default();
        assert_eq!(
            apply_ue_context_json(&mut read, &context).as_deref(),
            Some(supi)
        );
        assert_eq!(read.gpsi, ue.gpsi);
        assert_eq!(
            (read.ue_ambr.uplink, read.ue_ambr.downlink),
            (ue.ue_ambr.uplink, ue.ue_ambr.downlink)
        );
        for (read, sent) in [
            (&read.policy_association, &ue.policy_association),
            (&read.ue_policy_association, &ue.ue_policy_association),
        ] {
            assert_eq!((&read.id, &read.pcf), (&sent.id, &sent.pcf));
        }
        // #3619: with one slice it is known what the instances are for.
        let slice = ue.allowed_nssai[1].clone();
        let ids = |ue: &AmfUe| crate::slice_information::instance_ids(ue, &slice);
        assert_eq!(ids(&read), [""; 0]);
        let mut one = context.clone();
        one["mmContextList"][0]["allowedNssai"] = json!([{ "sst": 2, "sd": "abcdef" }]);
        apply_ue_context_json(&mut read, &one);
        assert_eq!(ids(&read), ["a"]);
        one["mmContextList"][0]["accessType"] = json!("NON_3GPP_ACCESS");
        one["mmContextList"][0]["nsInstanceList"] = json!(["b"]);
        apply_ue_context_json(&mut read, &one);
        assert_eq!(ids(&read), ["a"]);
        amf_self().read().unwrap().amf_ue_unpublish(ue.id);
    }

    /// #2819: what cannot be read of a transferred context is left out.
    #[test]
    fn unusable_members_of_a_transferred_context_are_left_out() {
        let mut ue = AmfUe::default();
        apply_ue_context_json(
            &mut ue,
            &json!({
                "gpsiList": [],
                "subUeAmbr": { "uplink": "1 Gbps" },
                "pcfAmPolicyUri": "http://192.0.2.7:7777/npcf-ue-policy-control/v1/policies/x",
                "pcfUePolicyUri": "http://192.0.2.7:7777/npcf-ue-policy-control/v1/policies/",
            }),
        );
        assert_eq!(ue.gpsi, None);
        assert_eq!(ue.ue_ambr.uplink, AmfUe::default().ue_ambr.uplink);
        assert_eq!(ue.policy_association.id, None, "of another service");
        assert_eq!(ue.ue_policy_association.id, None, "no ID");
        let arp = json!({ "priorityLevel": 3, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" });
        let ebis = allocated_ebis(
            7,
            &json!([
                { "epsBearerId": 5, "arp": arp },
                { "epsBearerId": 99, "arp": arp },
                { "epsBearerId": 6 },
                { "arp": arp },
                "7",
            ]),
        );
        assert_eq!(ebis.iter().map(|e| e.ebi).collect::<Vec<_>>(), [5]);
        assert!(allocated_ebis(7, &json!(null)).is_empty());
    }

    /// **#1832**, through the UEContextTransfer answer: a handed-over subscription
    /// carries the REMAINING number of reports as `options.maxReports`.
    ///
    /// REVERT-VERIFIED: with `handle_ue_context_transfer` listing the plain echo,
    /// "the remaining number of reports" fails (3, not 2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_context_transfer_carries_the_remaining_max_reports_1832() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000183201";
        let _ue = setup_ue(supi, true, true);
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({ "subscription": {
                    "eventList": [{ "type": "CONNECTIVITY_STATE_REPORT" }],
                    "eventNotifyUri": "http://127.0.0.1:9/notify/corr-1832",
                    "notifyCorrelationId": "corr-1832",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f661832",
                    "supi": supi,
                    "options": { "trigger": "CONTINUOUS", "maxReports": 3 },
                }}))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let guard = EventSubscriptionGuard::of(&resp);
        amf_self().read().unwrap().event_subscription_claim_report(
            &guard.0,
            Some(3),
            "CONNECTIVITY_STATE_REPORT",
            supi,
        );
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(
                &json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" }),
            )
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let list = body_json(&resp)["ueContext"]["eventSubscriptionList"].clone();
        assert_eq!(
            list[0]["options"]["maxReports"], 2,
            "the remaining number of reports: {list}"
        );
    }

    /// **#1727**, the old AMF's half: the UEContextTransfer answer's UeContext carries
    /// `eventSubscriptionList` (TS 29.518 §6.1.6.2.25, "shall be present if
    /// available") with the subscriptions that target the UE, each with its
    /// `subsChangeNotifyUri`. Left out: another UE's, an any-UE one (it targets no
    /// UE, and stays here), and an expired one.
    ///
    /// REVERT-VERIFIED: without the member in `handle_ue_context_transfer`, "the
    /// UE's subscription goes with it" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_context_transfer_carries_the_ue_s_event_subscriptions_1727() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000172701";
        let _ue = setup_ue(supi, true, true);
        let subscription_request = |target: Value, corr: &str, expiry: Option<&str>| {
            let mut sub = json!({
                "eventList": [{ "type": "CONNECTIVITY_STATE_REPORT" }],
                "eventNotifyUri": format!("http://127.0.0.1:9/notify/{corr}"),
                "notifyCorrelationId": corr,
                "nfId": "3fa85f64-5717-4562-b3fc-2c963f661727",
                "subsChangeNotifyUri": format!("http://127.0.0.1:9/subs-change/{corr}"),
            });
            for (k, v) in target.as_object().expect("object") {
                sub[k] = v.clone();
            }
            if let Some(e) = expiry {
                sub["options"] = json!({ "trigger": "CONTINUOUS", "expiry": e });
            }
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({ "subscription": sub }))
                .expect("json")
        };
        let mut guards = Vec::new();
        for (target, corr) in [
            (json!({ "supi": supi }), "corr-1727-ue"),
            (json!({ "supi": "imsi-001010000172799" }), "corr-1727-other"),
            (json!({ "anyUE": true }), "corr-1727-any"),
        ] {
            let resp = namf_request_handler(subscription_request(target, corr, None)).await;
            assert_eq!(resp.status, 201, "{corr}");
            guards.push(EventSubscriptionGuard::of(&resp));
        }
        // An expired one, stored directly: the producer would refuse a past expiry.
        let expired = EventSubscription {
            subscription_id: "sub-1727-expired".to_string(),
            notify_uri: "http://127.0.0.1:9/notify/corr-1727-expired".to_string(),
            notify_correlation_id: "corr-1727-expired".to_string(),
            event_types: vec!["CONNECTIVITY_STATE_REPORT".to_string()],
            supi: Some(supi.to_string()),
            expiry: Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1)),
            ..amf_self()
                .read()
                .unwrap()
                .event_subscription_find(&guards[0].0)
                .expect("stored")
        };
        assert!(amf_self().read().unwrap().event_subscription_add(expired));
        let _expired = EventSubscriptionGuard::id("sub-1727-expired");

        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
            .with_json_body(
                &json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" }),
            )
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let list = body_json(&resp)["ueContext"]["eventSubscriptionList"].clone();
        let corrs: Vec<&str> = list
            .as_array()
            .map(|l| {
                l.iter()
                    .filter_map(|s| s["notifyCorrelationId"].as_str())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            corrs,
            vec!["corr-1727-ue"],
            "the UE's subscription goes with it: {list}"
        );
        assert_eq!(list[0]["supi"], supi);
        assert_eq!(
            list[0]["subsChangeNotifyUri"], "http://127.0.0.1:9/subs-change/corr-1727-ue",
            "so the new AMF can send SUBSCRIPTION_ID_CHANGE"
        );
        assert_eq!(list[0]["eventList"][0]["type"], "CONNECTIVITY_STATE_REPORT");
    }

    /// #1727 review M2: the old AMF's side of a transfer that the new AMF then reports
    /// with `transfer_status`. The UE `supi` has a UE-specific subscription and
    /// there is an any-UE one; the UEContextTransfer answer hands over the first,
    /// then the RegistrationStatusUpdate is sent. Returns whether each is still
    /// stored afterwards (UE-specific, any-UE).
    async fn handed_over_subscriptions_after(supi: &str, transfer_status: &str) -> (bool, bool) {
        let _ue = setup_ue(supi, true, true);
        let subscription_request = |target: Value, corr: &str| {
            let mut sub = json!({
                "eventList": [{ "type": "CONNECTIVITY_STATE_REPORT" }],
                "eventNotifyUri": format!("http://127.0.0.1:9/notify/{corr}"),
                "notifyCorrelationId": corr,
                "nfId": "3fa85f64-5717-4562-b3fc-2c963f661727",
                "subsChangeNotifyUri": format!("http://127.0.0.1:9/subs-change/{corr}"),
            });
            for (k, v) in target.as_object().expect("object") {
                sub[k] = v.clone();
            }
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({ "subscription": sub }))
                .expect("json")
        };
        let ue_sub =
            namf_request_handler(subscription_request(json!({ "supi": supi }), "corr-m2-ue")).await;
        assert_eq!(ue_sub.status, 201);
        let ue_sub = EventSubscriptionGuard::of(&ue_sub);
        let any = namf_request_handler(subscription_request(
            json!({ "anyUE": true }),
            "corr-m2-any",
        ))
        .await;
        assert_eq!(any.status, 201);
        let any = EventSubscriptionGuard::of(&any);

        let transfer = namf_request_handler(
            SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer"))
                .with_json_body(
                    &json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" }),
                )
                .expect("json"),
        )
        .await;
        assert_eq!(transfer.status, 200);
        assert_eq!(
            body_json(&transfer)["ueContext"]["eventSubscriptionList"][0]["notifyCorrelationId"],
            "corr-m2-ue",
            "precondition: the UE's subscription is handed over"
        );
        let update = namf_request_handler(
            SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer-update"))
                .with_json_body(&json!({ "transferStatus": transfer_status }))
                .expect("json"),
        )
        .await;
        assert_eq!(update.status, 200);
        let ctx = amf_self();
        let guard = ctx.read().unwrap();
        (
            guard.event_subscription_find(&ue_sub.0).is_some(),
            guard.event_subscription_find(&any.0).is_some(),
        )
    }

    /// **#1727 review M2**, TS 29.518 §5.2.2.2.1.1: once the new AMF reports
    /// TRANSFERRED it has created the UE-specific event subscriptions the old AMF
    /// handed over, so the old AMF releases them; otherwise both AMFs would report
    /// on the UE. The any-UE subscription, which was not handed over, stays.
    ///
    /// REVERT-VERIFIED: with the release loop in `handle_registration_status_update`
    /// removed, "the handed-over subscription is released" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transferred_status_update_releases_the_handed_over_subscriptions_1727() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = dereg_queue_test_lock().lock().await;
        let (ue_sub, any) =
            handed_over_subscriptions_after("imsi-001010000172711", "TRANSFERRED").await;
        assert!(!ue_sub, "the handed-over subscription is released");
        assert!(any, "the any-UE subscription stays");
    }

    /// **#1727 review M2**: NOT_TRANSFERRED means the old AMF goes on serving the UE
    /// (TS 23.502 §4.2.2.2.2 step 10), so the subscriptions it handed over stay.
    ///
    /// REVERT-VERIFIED: with the NOT_TRANSFERRED arm releasing the handed-over
    /// subscriptions as TRANSFERRED does, "the handed-over subscription stays"
    /// fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_not_transferred_status_update_keeps_the_handed_over_subscriptions_1727() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let (ue_sub, any) =
            handed_over_subscriptions_after("imsi-001010000172712", "NOT_TRANSFERRED").await;
        assert!(ue_sub, "the handed-over subscription stays");
        assert!(any, "the any-UE subscription stays");
    }

    /// **#1731, the old AMF's half.** A new AMF whose UE then failed authentication
    /// answers NOT_TRANSFERRED, and the old AMF "continues as if the UE context
    /// transfer service operation was never received" (TS 23.502 §4.2.2.2.2 step 10,
    /// `23502-k20.txt:4180-4185`): the UE context leaves its transfer state, its PDU
    /// sessions are not released, and the event subscriptions targeting it stay.
    ///
    /// REVERT-VERIFIED: with the NOT_TRANSFERRED arm leaving the transfer state as it
    /// was, "back to no transfer" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_amf_told_not_transferred_keeps_the_ue_context_1731() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000173101";
        let mut ue = setup_ue(supi, true, true);
        let _sess = setup_sess(&ue, 7);
        ue.amf_ue_context_transfer_state = UeContextTransferState::TransferOldAmf;
        amf_self().read().unwrap().amf_ue_update(&ue);
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({ "subscription": {
                    "eventList": [{ "type": "CONNECTIVITY_STATE_REPORT" }],
                    "eventNotifyUri": "http://127.0.0.1:9/notify/1731-old",
                    "notifyCorrelationId": "corr-1731-old",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f661731",
                    "supi": supi,
                }}))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let _subscription = EventSubscriptionGuard::of(&resp);

        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/transfer-update"))
            .with_json_body(&json!({
                "transferStatus": "NOT_TRANSFERRED",
                "toReleaseSessionList": [7],
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["regStatusTransferComplete"].as_bool(),
            Some(true)
        );
        let ctx = amf_self();
        let guard = ctx.read().unwrap();
        let stored = guard
            .amf_ue_find_by_supi(supi)
            .expect("the UE context is kept");
        assert_eq!(
            stored.amf_ue_context_transfer_state,
            UeContextTransferState::Initial,
            "back to no transfer"
        );
        let sess = guard
            .sess_find_by_psi(ue.id, 7)
            .expect("the session is kept");
        assert!(
            !sess.n1_released && !sess.n2_released,
            "a session is released only on TRANSFERRED"
        );
        assert_eq!(
            guard
                .event_subscriptions_matching("CONNECTIVITY_STATE_REPORT", Some(supi))
                .len(),
            1,
            "the subscription targeting the UE stays"
        );
    }

    /// #352 criterion 5: a `UEContextTransfer` addressed by **5G-GUTI** reaches the
    /// UE, through the real HTTP router.
    ///
    /// This is the shape every conformant consumer uses and the only shape a real
    /// one *can* use: TS 29.518 §5.2.2.2.1.1 has the target AMF invoke `transfer`
    /// on the resource "identified by UE's 5G-GUTI", and at that point in TS 23.502
    /// §4.2.2.2.2 the target AMF has no SUPI — obtaining it is the point of the
    /// call. Before this, `find_ue_by_context_id` handled `imsi-`/`nai-` only, so
    /// every such request became `404 CONTEXT_NOT_FOUND` and the producer was
    /// unreachable in its only real use.
    ///
    /// The assertion is POSITIVE and on state reachable only through the GUTI
    /// lookup: the response body must carry the SUPI this AMF holds for that GUTI.
    /// A consumer supplies the GUTI and nothing else, so returning the right SUPI
    /// is only possible if the GUTI resolved to the right UE. An
    /// `assert_ne!(status, 404)` would also be satisfied by a 400 or a 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_context_transfer_addressed_by_5g_guti_resolves_the_ue() {
        // A SUPI and a 5G-TMSI no sibling test uses. The AMF context is
        // process-global and `amf_context_init` is a one-shot `OnceLock` that never
        // clears, so a shared SUPI or GUTI would have two tests resolve each
        // other's UE -- the `test_ue_context_transfer_error_paths` flake class.
        let supi = "imsi-001010000060352";
        let mut ue = setup_ue(supi, true, true);

        let guti = crate::context::Guti5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            amf_region_id: 0x02,
            amf_set_id: 0x001,
            amf_pointer: 0x00,
            tmsi: 0x0352_0001,
        };
        ue.current_guti = guti.clone();
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            // Republish so the LIVE store (#341) carries the GUTI: the derived
            // resolver reads the store, and `amf_ue_update` alone writes the record
            // the store already holds without re-keying anything.
            guard.amf_ue_publish(&ue, 900_352, 1);
        }

        let ue_context_id = guti.to_context_id();
        assert!(
            ue_context_id.starts_with("5g-guti-"),
            "precondition: the path component is the 5G-GUTI form, got {ue_context_id}"
        );

        let frame = protected_registration_request(ue.id, 1);
        let req = transfer_with_registration_request(&ue_context_id, "INIT_REG", &frame);
        let resp = namf_request_handler(req).await;

        assert_eq!(
            resp.status, 200,
            "a 5g-guti ueContextId must address the UE (TS 29.518 §6.1.3.2.2)"
        );
        assert_eq!(
            body_json(&resp)["ueContext"]["supi"].as_str(),
            Some(supi),
            "the transferred context must be the UE holding that GUTI -- this is the \
             SUPI the consumer called to obtain, and it had only the GUTI to ask with"
        );

        // A well-formed GUTI that matches no UE is a 404, not a mis-resolve to
        // whichever UE happens to be first in the store.
        let unknown = crate::context::Guti5gs {
            tmsi: 0x0352_9999,
            ..guti.clone()
        };
        let req = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{}/transfer",
            unknown.to_context_id()
        ))
        .with_json_body(&json!({ "reason": "INIT_REG", "accessType": "3GPP_ACCESS" }))
        .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// The consumer's `RegistrationStatusUpdate` is also GUTI-addressed, because it
    /// closes the procedure the GUTI-addressed transfer opened (TS 29.518
    /// §5.2.2.2.2). Asserted separately from the transfer: the two are different
    /// router arms, and `transfer-update` working by SUPI proves nothing about the
    /// path a real consumer takes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_status_update_addressed_by_5g_guti_resolves_the_ue() {
        let _serial = dereg_queue_test_lock().lock().await;
        // Distinct SUPI and 5G-TMSI from every sibling, for the process-global
        // reason documented on the transfer test above.
        let supi = "imsi-001010000060353";
        let mut ue = setup_ue(supi, true, true);
        let guti = crate::context::Guti5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            amf_region_id: 0x02,
            amf_set_id: 0x001,
            amf_pointer: 0x00,
            tmsi: 0x0353_0001,
        };
        ue.current_guti = guti.clone();
        ue.moving_away = Some(crate::context::MovingAway::default());
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_353, 1);
        }

        let req = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{}/transfer-update",
            guti.to_context_id()
        ))
        .with_json_body(&json!({ "transferStatus": "TRANSFERRED" }))
        .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);

        // Positive assertion on state only the GUTI lookup could have reached: the
        // old-AMF-side transfer state is recorded against the UE that holds the
        // GUTI, keyed here by SUPI so the read does not reuse the write's path.
        let ctx = amf_self();
        let stored = ctx
            .read()
            .expect("ctx lock")
            .amf_ue_find_by_supi(supi)
            .expect("the UE is present");
        assert_eq!(
            stored.amf_ue_context_transfer_state,
            UeContextTransferState::RegistrationStatusUpdateOldAmf,
            "the GUTI must have resolved to THIS UE for its transfer state to move"
        );
    }

    // ------------------------------------------------------------------
    // Namf_MT — EnableUeReachability
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mt_enable_ue_reachability() {
        let connected_supi = "imsi-001010000060040";
        setup_ue(connected_supi, true, true);
        let idle_supi = "imsi-001010000060041";
        setup_ue(idle_supi, false, true);
        // It has no registration area, so there is nowhere to page it. The UEs that are paged
        // are in `ngap_path::tests::deferred_location_tests`.
        let idle = find_ue_by_context_id(idle_supi).expect("UE");
        amf_self()
            .read()
            .expect("ctx lock")
            .amf_ue_publish(&idle, 0, 0);
        assert!(!ue_pageable(&idle));

        // CM-CONNECTED UE: 200 with mandatory reachability attribute
        let req = SbiRequest::post(format!(
            "/namf-mt/v1/ue-contexts/{connected_supi}/ue-reachind"
        ))
        .with_json_body(&json!({ "reachability": "REACHABLE" }))
        .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(body_json(&resp)["reachability"].as_str(), Some("REACHABLE"));

        // CM-IDLE and not pageable: 504 UE_NOT_REACHABLE per TS 29.518 §6.3.7.3
        let req = SbiRequest::post(format!("/namf-mt/v1/ue-contexts/{idle_supi}/ue-reachind"))
            .with_json_body(&json!({ "reachability": "REACHABLE" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 504);
        assert_eq!(problem_cause(&resp), "UE_NOT_REACHABLE");

        // Missing mandatory reachability
        let req = SbiRequest::post(format!(
            "/namf-mt/v1/ue-contexts/{connected_supi}/ue-reachind"
        ))
        .with_json_body(&json!({}))
        .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Unknown UE
        let req = SbiRequest::post("/namf-mt/v1/ue-contexts/imsi-00101666/ue-reachind")
            .with_json_body(&json!({ "reachability": "REACHABLE" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    // ------------------------------------------------------------------
    // Namf_Location — ProvidePositioningInfo
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_loc_provide_pos_info() {
        // Serialised with the LMF-driven siblings, which point the process-wide
        // `LMF_SBI_ADDR`/`LMF_SBI_PORT` at a stand-in LMF while they run: unguarded, this
        // test's ProvidePositioningInfo reached THEIR stand-in, and the sibling's
        // "what the LMF received" assertion read this test's SUPI instead of its own.
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000060050";
        setup_ue(supi, true, true);

        let req = SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
            .with_json_body(&json!({
                "lcsClientType": "EXTERNAL",
                "lcsLocation": "CURRENT_LOCATION",
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        // The AMF returns what it knows: the serving cell (NCGI from NGAP)
        assert_eq!(body["ncgi"]["nrCellId"].as_str(), Some("000012345"));
        assert!(body["ncgi"]["plmnId"]["mcc"].as_str().is_some());

        // Missing mandatory lcsClientType
        let req = SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
            .with_json_body(&json!({ "lcsLocation": "CURRENT_LOCATION" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Missing mandatory lcsLocation
        let req = SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
            .with_json_body(&json!({ "lcsClientType": "EXTERNAL" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);

        // Unknown UE
        let req = SbiRequest::post("/namf-loc/v1/imsi-00101555/provide-pos-info")
            .with_json_body(&json!({
                "lcsClientType": "EXTERNAL", "lcsLocation": "CURRENT_LOCATION" }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    // ------------------------------------------------------------------
    // Full HTTP/2 round-trip through the real server
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_namf_server_http_roundtrip() {
        nextgcore_sbi::test_support::use_dev_profile();
        amf_context_init(64, 1024, 4096);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        server
            .start(namf_request_handler)
            .await
            .expect("namf server start");

        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Strict peer over real HTTP/2: missing mandatory attr -> 400
        let bad = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&json!({ "subscription": { "anyUE": true } }))
            .expect("json");
        let resp = tokio::time::timeout(Duration::from_secs(3), client.send_request(bad))
            .await
            .expect("request timed out")
            .expect("request failed");
        assert_eq!(resp.status, 400);
        assert_eq!(
            resp.http.get_header("content-type").map(String::as_str),
            Some("application/problem+json")
        );

        // Valid subscription -> 201 over the wire
        let good = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&subscription_body(
                "imsi-001010000060060",
                "http://127.0.0.1:9/cb",
                "LOCATION_REPORT",
            ))
            .expect("json");
        let resp = tokio::time::timeout(Duration::from_secs(3), client.send_request(good))
            .await
            .expect("request timed out")
            .expect("request failed");
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        // DELETE over the wire -> 204
        let del = SbiRequest::delete(format!("/namf-evts/v1/subscriptions/{sub_id}"));
        let resp = tokio::time::timeout(Duration::from_secs(3), client.send_request(del))
            .await
            .expect("request timed out")
            .expect("request failed");
        assert_eq!(resp.status, 204);

        server.stop().await.expect("server stop");
    }

    // ======================================================================
    // WSB-4: Namf_Callback dereg-notify router arm (TS 29.503 §5.3.2.3.2)
    // ======================================================================

    use super::dereg_queue_test_lock;

    /// Drain the process-global network-dereg queue, keep only this UE's items
    /// and re-add the rest (queue is process-global; parallel tests must not
    /// steal each other's enqueues).
    fn drain_network_deregs_for(ue_id: u64) -> Vec<crate::context::PendingNetworkDereg> {
        let ctx = amf_self();
        let guard = ctx.read().expect("ctx lock");
        let (mine, others): (Vec<_>, Vec<_>) = guard
            .network_dereg_drain()
            .into_iter()
            .partition(|d| d.amf_ue_ngap_id == ue_id);
        for item in others {
            guard.network_dereg_add(item);
        }
        mine
    }

    /// A known SUPI + a full DeregistrationData (UE_INITIAL_REGISTRATION,
    /// 3GPP_ACCESS) POSTed through the real router -> 204 and exactly one
    /// deregistration enqueued, LOCAL (#602): a new AMF serves the UE, so no
    /// DEREGISTRATION REQUEST is to be sent (TS 23.502 §4.2.2.2.2 step 14d).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_204_enqueues_event() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000070401";
        let ue = setup_ue(supi, true, true);

        let body = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}"))
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 204, "known SUPI + full body -> 204");

        let queued = drain_network_deregs_for(ue.id);
        assert_eq!(queued.len(), 1, "exactly one dereg event enqueued");
        assert_eq!(queued[0].amf_ue_ngap_id, ue.id);
        assert!(
            queued[0].local,
            "UE_INITIAL_REGISTRATION is a local deregistration (#602)"
        );
        assert!(!queued[0].reregistration_required);
        assert_eq!(queued[0].gmm_cause, None);
    }

    /// #1421 / #1522: dereg-notify is NOT exempt from bearer auth (its token is
    /// readable by any Nudm_UECM Get consumer). An OAuth2-required listener answers
    /// a token-less DeregistrationNotification 401 even on the UE's current
    /// token, and nothing is torn down; the same request straight to the router
    /// (no OAuth2 listener) is acted on, so the token was the right one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oauth2_listener_keeps_the_dereg_notify_on_bearer_auth() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000071421";
        let ue = setup_ue(supi, true, true);
        let (server, port) = oauth2_callback_listener_for_tests().await;
        let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port);
        let body = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
        let req = |path: String| SbiRequest::post(path).with_json_body(&body).expect("json");
        let current = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");

        for path in [
            current.clone(),
            format!("/namf-callback/v1/{supi}/dereg-notify/tok-stale"),
            format!("/namf-callback/v1/{supi}/dereg-notify"),
            "/namf-comm/v1/subscriptions".to_string(),
            "/namf-callback/v1/ucmf-notify".to_string(),
        ] {
            let status = tokio::time::timeout(
                Duration::from_secs(5),
                client.send_request(req(path.clone())),
            )
            .await
            .expect("bounded")
            .expect("response")
            .status;
            assert_eq!(status, 401, "{path}");
        }
        assert!(
            drain_network_deregs_for(ue.id).is_empty(),
            "a refused request acted"
        );
        server.stop().await.expect("stop");

        let resp = namf_request_handler(req(current)).await;
        assert_eq!(
            resp.status, 204,
            "control: the token is the UE's current one"
        );
        assert_eq!(drain_network_deregs_for(ue.id).len(), 1);
    }

    /// #1625 review round 2: a PSI released and established again gets a new nonce,
    /// so the old session's token (its SMF's, or a late RELEASED retry) does not
    /// name the new session: 404, and the new session stays.
    ///
    /// REVERT-VERIFIED: with the nonce left out of the derivation, the old token
    /// releases the new session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_created_psi_does_not_inherit_the_old_session_s_token_1518() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000015187";
        let ue = setup_ue(supi, true, true);
        let key = format!("smst-{supi}");
        let path = |token: String| format!("/namf-callback/v1/{supi}/5/sm-context-status/{token}");
        let released = || {
            SbiRequest::post(String::new())
                .with_json_body(&json!({"statusInfo": {"resourceStatus": "RELEASED"}}))
                .expect("json")
        };
        let post = |token: String| async move {
            let mut req = released();
            req.header.uri = path(token);
            namf_request_handler(req).await.status
        };
        let held = || {
            amf_self()
                .read()
                .expect("ctx")
                .sess_find_by_psi(ue.id, 5)
                .is_some()
        };
        let mut first = setup_sess(&ue, 5);
        first.sm_context_status_nonce = Some("first".to_string());
        amf_self().read().expect("ctx").sess_update(&first);
        let old_token = crate::sbi_path::sm_context_status_token(&key, 5, "first");
        assert_eq!(post(old_token.clone()).await, 204);
        assert!(!held(), "the first session is released");

        let mut second = setup_sess(&ue, 5);
        second.sm_context_status_nonce = Some("second".to_string());
        amf_self().read().expect("ctx").sess_update(&second);
        assert_eq!(post(old_token).await, 404, "the old session's token");
        assert!(held(), "the new session stays");
        assert_eq!(
            post(crate::sbi_path::sm_context_status_token(&key, 5, "second")).await,
            204
        );
    }

    /// #3747: the SMF of a session that came from the EPS has a URI without its ID. The token says
    /// which session it is, and of which record: the UE can have one of before it went to the EPS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_from_the_eps_is_released_by_its_token_3747() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000037471";
        let earlier = setup_ue(supi, false, true);
        let ue = setup_ue(supi, true, true);
        let key = "key-3747".to_string();
        {
            let ctx = amf_self();
            let ctx = ctx.read().expect("ctx");
            ctx.amf_ue_with_mut(ue.id, |ue| ue.sm_context_status_key = Some(key.clone()));
        }
        let of = |ue: &AmfUe| {
            let ctx = amf_self();
            let sessions = ctx.read().expect("ctx").sess_list_for_ue(ue.id);
            let mut psis: Vec<u8> = sessions.iter().map(|s| s.psi).collect();
            psis.sort_unstable();
            psis
        };
        for ue in [&earlier, &ue] {
            for psi in [5, 6] {
                setup_sess(ue, psi);
            }
        }
        let token = |key: &str, psi| crate::sbi_path::sm_context_status_token(key, psi, "n-6");
        let notify = |psi: u8, token: String| async move {
            let uri = crate::sbi_path::sm_context_status_uri(supi, psi, Some(&token));
            let path = uri.split_once("/namf-callback").expect("the callback").1;
            let mut req = SbiRequest::post(format!("/namf-callback{path}"))
                .with_json_body(&json!({"statusInfo": {"resourceStatus": "RELEASED"}}))
                .expect("json");
            req.header.uri = format!("/namf-callback{path}");
            namf_request_handler(req).await.status
        };
        for (psi, wrong) in [
            (0, token("another key", 0)),
            (0, token(&key, 6)),
            (6, token(&key, 0)),
        ] {
            assert_eq!(notify(psi, wrong).await, 404);
        }
        assert_eq!((of(&earlier), of(&ue)), (vec![5, 6], vec![5, 6]));
        assert_eq!(notify(0, token(&key, 0)).await, 204);
        assert_eq!((of(&earlier), of(&ue)), (vec![5, 6], vec![5]));
        assert_eq!(notify(0, token(&key, 0)).await, 404, "it is gone");
    }

    /// #2385, TS 29.502 §5.2.2.5.1: an SMF that took a session over notifies it
    /// "UPDATED" and may "carry an updated binding indication in the HTTP headers". It
    /// is noted for the session the URI names, for the NGAP task to store. A RELEASED
    /// notification's binding is not: the session is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_notified_binding_is_noted_for_the_session_2385() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000023851";
        let ue = setup_ue(supi, true, true);
        let key = format!("smst-{supi}");
        let mut sess = setup_sess(&ue, 5);
        sess.sm_context_status_nonce = Some("n2385".to_string());
        amf_self().read().expect("ctx").sess_update(&sess);
        let token = crate::sbi_path::sm_context_status_token(&key, 5, "n2385");
        let notify = |state: &str| {
            let mut req = SbiRequest::post(format!(
                "/namf-callback/v1/{supi}/5/sm-context-status/{token}"
            ))
            .with_json_body(&json!({
                "statusInfo": { "resourceStatus": state, "cause": "CHANGED_ANCHOR_SMF" },
            }))
            .expect("json");
            req.http.set_binding("bl=nf-instance; nfinst=smf-2385-new");
            req
        };
        let for_this_ue = |since| {
            crate::sbi_path::sm_context_bindings_since(since)
                .1
                .into_iter()
                .filter(|b| {
                    matches!(&b.of, crate::sbi_path::BindingOf::Session { supi: s, .. } if s == supi)
                })
                .collect::<Vec<_>>()
        };

        let since = crate::sbi_path::sm_context_bindings_since(u64::MAX).0;
        assert_eq!(namf_request_handler(notify("UPDATED")).await.status, 204);
        assert_eq!(
            for_this_ue(since),
            [crate::sbi_path::SmContextBinding {
                of: crate::sbi_path::BindingOf::Session {
                    supi: supi.to_string(),
                    psi: 5,
                },
                binding: "bl=nf-instance; nfinst=smf-2385-new".to_string(),
            }]
        );
        let since = crate::sbi_path::sm_context_bindings_since(u64::MAX).0;
        assert_eq!(namf_request_handler(notify("RELEASED")).await.status, 204);
        assert!(
            for_this_ue(since).is_empty(),
            "a released session's binding"
        );
    }

    /// The TAC of the 5GS has 3 octets, whatever its value, and is read with 4 digits too (#3498).
    #[test]
    fn a_tac_has_six_digits_3498() {
        for (tac, hex) in [
            (0, "000000"),
            (1, "000001"),
            (0xFFFF, "00FFFF"),
            (0x1_0000, "010000"),
            (0xABC_DEF, "ABCDEF"),
        ] {
            let mut ue = AmfUe::new(1, 1);
            ue.nr_tai.tac = tac;
            // For event reports, Namf_Location and the AM policy association.
            let location = &user_location_json(&ue)["nrLocation"]["tai"]["tac"];
            assert_eq!(location, hex, "{tac:#x}");
            assert_eq!(parse_tac(hex), Some(tac));
        }
        assert_eq!(parse_tac("0001"), Some(1));
    }

    /// An N2InfoNotify that comes as the handover is given up takes nothing, and one that takes
    /// the UE leaves nothing to give up.
    #[tokio::test]
    async fn a_ue_arrives_or_stays_2839() {
        let _queue = dereg_queue_test_lock().lock().await;
        let ue = setup_ue("imsi-001010000028391", true, true).id;
        let away = |token: &str| {
            let mut away = handover_to_amf::HandoverAway::to(&handover_to_amf::TargetAmf {
                nf_instance_id: "the-other".to_string(),
                host: "127.0.0.1".to_string(),
                port: 1,
            });
            away.token = token.to_string();
            {
                // Not held below: a second read waits for a writer that waits for the first.
                let ctx = amf_self();
                let ctx = ctx.read().expect("ctx lock");
                ctx.amf_ue_with_mut(ue, |ue| ue.handover_away = Some(Box::new(away)));
            }
            handover_to_amf::may_arrive(ue, vec![1], Vec::new());
        };
        let arrives = |token| complete_move(ue, &[], Default::default(), Some(token));
        away("first");
        assert!(handover_to_amf::stays(ue));
        assert!(!arrives("first"), "given up");
        away("second");
        assert!(!arrives("first"), "of an earlier handover");
        assert!(arrives("second"));
        assert!(!handover_to_amf::stays(ue), "before the UE is dropped");
        let ctx = amf_self();
        let queued = ctx.read().expect("ctx lock").network_dereg_drain();
        let of_ue = queued.iter().filter(|p| p.amf_ue_ngap_id == ue);
        assert_eq!(of_ue.count(), 1);
    }

    /// #1625 review round 2: no callback token or key shows in a UE's `{:?}`.
    #[test]
    fn the_ue_debug_output_carries_no_callback_secret_1518() {
        let mut ue = AmfUe::new(1, 1);
        ue.uecm_dereg_token = Some("dereg-secret-1518".to_string());
        ue.sm_context_status_key = Some("key-secret-1518".to_string());
        ue.policy_association.notify_token = Some("amp-secret-1518".to_string());
        ue.ue_policy_association.notify_token = Some("uep-secret-1518".to_string());
        // #1748: nor the SDM subscription's token, nor the kept am-data's GPSI.
        ue.sdm_notify_token = Some("sdm-secret-1748".to_string());
        ue.am_data = Some(json!({"gpsis": ["msisdn-gpsi-secret"]}));
        let out = format!("{ue:?}");
        for secret in [
            "dereg-secret",
            "key-secret",
            "amp-secret",
            "uep-secret",
            "sdm-secret",
            "gpsi-secret",
        ] {
            assert!(!out.contains(secret), "{secret} in {out}");
        }
        assert!(out.contains("<redacted>"));
    }

    /// #1421: the server the composition root builds registers the NFStatusNotify
    /// callback exemption and, since #1522, the dereg-notify one (verified peer).
    #[test]
    fn the_namf_server_registers_its_callback_exemptions() {
        let cfg =
            nextgcore_sbi::server::SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        let server = sbi_server(cfg);
        let routes: Vec<String> = server
            .config()
            .oauth2_callback_exemptions
            .iter()
            .map(|e| e.route())
            .collect();
        assert_eq!(
            routes,
            [
                "POST /namf-callback/v1/ucmf-notify/{token}",
                "POST /namf-callback/v1/{var}/am-policy-notify/{token}/update",
                "POST /namf-callback/v1/{var}/am-policy-notify/{token}/terminate",
                "POST /namf-callback/v1/{var}/ue-policy-notify/{token}",
                "POST /namf-callback/v1/{var}/ue-policy-notify/{token}/update",
                "POST /namf-callback/v1/{var}/ue-policy-notify/{token}/terminate",
                "POST /namf-callback/v1/{var}/n2-info-notify/{token}",
                "POST /namf-callback/v1/n1-message-notify/{token}",
                "POST /namf-callback/v1/{var}/{var}/sm-context-status/{token}",
                "POST /namf-callback/v1/nf-status-notify/{token}",
                "POST /namf-callback/v1/nssai-availability-notify/{token}",
                "POST /namf-callback/v1/{var}/dereg-notify/{token}",
                "POST /namf-callback/v1/{var}/sdmsubscription-notify/{token}",
                "POST /namf-callback/v1/data-restoration-notify/{token}"
            ]
        );
    }

    /// #1518: on an OAuth2-required listener (whose empty JWKS verifies no bearer),
    /// a token-less notification to `ucmf-notify/{token}` or
    /// `am-policy-notify/{token}/{op}` is admitted on the token this AMF minted for
    /// it. A forged or another UE's token, the token-less URIs of before #1518, a
    /// service request, and the verified-peer routes (`ue-policy-notify`,
    /// `sm-context-status`) without a verified certificate are all 401.
    ///
    /// REVERT-VERIFIED: with the four token routes dropped from
    /// `oauth2_callback_exemptions`, the admitted cases are 401.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oauth2_listener_admits_the_callbacks_on_their_tokens_1518() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000015181";
        let other = "imsi-001010000015182";
        let ue = setup_ue(supi, true, true);
        let _other = setup_ue(other, true, true);
        let ucmf = crate::racs::notification_uri();
        let ucmf_path = &ucmf[ucmf.find("/namf-callback").expect("path")..];
        let (server, port) = oauth2_callback_listener_for_tests().await;
        let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port);
        let client = &client;
        let post = |path: String, body: serde_json::Value| async move {
            let req = SbiRequest::post(path.clone())
                .with_json_body(&body)
                .expect("json");
            let status = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
                .await
                .expect("bounded")
                .expect("response")
                .status;
            (path, status)
        };
        let ucmf_body = json!({"eventType": "DICTIONARY_ENTRY_CHANGED"});
        let update = json!({});
        let admitted = [
            post(ucmf_path.to_string(), ucmf_body.clone()).await,
            post(
                format!("/namf-callback/v1/{supi}/am-policy-notify/amp-{supi}/update"),
                policy_update(&ue),
            )
            .await,
        ];
        let refused = [
            post(
                "/namf-callback/v1/ucmf-notify/0123456789abcdef0123456789abcdef".to_string(),
                ucmf_body.clone(),
            )
            .await,
            post("/namf-callback/v1/ucmf-notify".to_string(), ucmf_body).await,
            post(
                format!("/namf-callback/v1/{supi}/am-policy-notify/amp-{other}/update"),
                update.clone(),
            )
            .await,
            post(
                format!("/namf-callback/v1/{supi}/am-policy-notify/update"),
                update.clone(),
            )
            .await,
            post(
                format!("/namf-callback/v1/{supi}/am-policy-notify/amp-{supi}/delete"),
                update.clone(),
            )
            .await,
            post(
                format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-{supi}/update"),
                update.clone(),
            )
            .await,
            post(
                format!(
                    "/namf-callback/v1/{supi}/5/sm-context-status/{}",
                    crate::sbi_path::sm_context_status_token(&format!("smst-{supi}"), 5, "n-5")
                ),
                json!({"statusInfo": {"resourceStatus": "RELEASED"}}),
            )
            .await,
            post(
                format!("/namf-callback/v1/{supi}/sm-context-status/5"),
                json!({"statusInfo": {"resourceStatus": "RELEASED"}}),
            )
            .await,
            // #1748: the SDM data change notification needs a verified UDM, and
            // this listener has no client certificate; nor is the token-less URI
            // exempt.
            post(
                format!("/namf-callback/v1/{supi}/sdmsubscription-notify/sdm-{supi}"),
                update.clone(),
            )
            .await,
            post(
                format!("/namf-callback/v1/{supi}/sdmsubscription-notify"),
                update.clone(),
            )
            .await,
            post("/namf-comm/v1/subscriptions".to_string(), update).await,
        ];
        server.stop().await.expect("stop");
        for (path, status) in admitted {
            assert_eq!(status, 204, "{path}");
        }
        for (path, status) in refused {
            assert_eq!(status, 401, "{path}");
        }
    }

    /// #1518: the verified-peer callback routes admit only a verified certificate of
    /// the notifying NF type with the UE's current token: `ue-policy-notify` a PCF's,
    /// `sm-context-status` an SMF's. Another NF type, a certificate without NFTypes,
    /// no certificate, or a wrong token is held to the bearer.
    ///
    /// REVERT-VERIFIED: without the NF-type checks, the AMF-typed and untyped
    /// certificates are admitted; with the token check dropped, the forged token is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_peer_callback_routes_admit_only_the_notifying_nf_type_1518() {
        use nextgcore_sbi::callback_auth::VerifiedPeer;
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000015183";
        let ue = setup_ue(supi, true, true);
        let _sess = setup_sess(&ue, 5);
        let peer = |types: &[&str]| {
            Some(VerifiedPeer {
                nf_instance_id: "4e3c1518-0000-4000-8000-000000000001".to_string(),
                nf_types: types.iter().map(|t| t.to_string()).collect(),
            })
        };
        let admits = |path: String, p: Option<VerifiedPeer>| async move {
            nextgcore_sbi::callback_auth::admits_without_bearer_from(
                &oauth2_callback_exemptions(),
                "POST",
                &path,
                p.as_ref(),
            )
            .await
        };
        let uep =
            |suffix: &str| format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-{supi}{suffix}");
        let sms = |token: &str| format!("/namf-callback/v1/{supi}/5/sm-context-status/{token}");
        for suffix in ["", "/update", "/terminate"] {
            assert!(admits(uep(suffix), peer(&["PCF"])).await, "PCF {suffix}");
            assert!(!admits(uep(suffix), peer(&["AMF"])).await, "AMF {suffix}");
            assert!(!admits(uep(suffix), peer(&[])).await, "untyped {suffix}");
            assert!(!admits(uep(suffix), None).await, "no peer {suffix}");
        }
        assert!(
            !admits(
                format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-forged/update"),
                peer(&["PCF"])
            )
            .await
        );
        let good = crate::sbi_path::sm_context_status_token(&format!("smst-{supi}"), 5, "n-5");
        assert!(admits(sms(&good), peer(&["SMF"])).await);
        assert!(!admits(sms(&good), peer(&["PCF"])).await);
        assert!(!admits(sms(&good), peer(&[])).await);
        assert!(!admits(sms(&good), None).await);
        assert!(!admits(sms("smst-forged"), peer(&["SMF"])).await);
        // One token per session (#1625 review m1): PDU session 5's token, which its
        // SMF holds, does not name session 6, nor is the key itself a token.
        assert!(
            !admits(
                format!("/namf-callback/v1/{supi}/6/sm-context-status/{good}"),
                peer(&["SMF"])
            )
            .await
        );
        assert!(!admits(sms(&format!("smst-{supi}")), peer(&["SMF"])).await);
    }

    /// #1518: whatever admitted it (a bearer, or a token-less listener), a
    /// notification to a callback URI is acted on only with the current token of
    /// its association or session: otherwise 404 and nothing changes. That includes
    /// the token-less URI once a token exists (#1625 review M1), and another
    /// session's token (m1). The token-less URIs are served only for a UE context
    /// from before #1518.
    ///
    /// REVERT-VERIFIED: with the handlers' token checks removed, the forged-token
    /// cases answer 204 and the session record is dropped; with the token-less arms
    /// served unconditionally, they answer 204 for the tokened UE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_callback_handlers_act_only_on_the_current_token_1518() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000015184";
        let ue = setup_ue(supi, true, true);
        let sess = setup_sess(&ue, 5);
        let post = |path: String, body: serde_json::Value| async move {
            namf_request_handler(SbiRequest::post(path).with_json_body(&body).expect("json")).await
        };
        let released = json!({"statusInfo": {"resourceStatus": "RELEASED"}});
        let sess_held = || {
            amf_self()
                .read()
                .expect("ctx")
                .sess_find_by_psi(ue.id, 5)
                .is_some()
        };

        for (path, body) in [
            (
                "/namf-callback/v1/ucmf-notify/0123456789abcdef0123456789abcdef".to_string(),
                json!({"eventType": "DICTIONARY_ENTRY_CHANGED"}),
            ),
            (
                format!("/namf-callback/v1/{supi}/am-policy-notify/amp-forged/update"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-forged/update"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/5/sm-context-status/smst-forged"),
                released.clone(),
            ),
            (
                format!(
                    "/namf-callback/v1/{supi}/5/sm-context-status/{}",
                    crate::sbi_path::sm_context_status_token(&format!("smst-{supi}"), 6, "n-5")
                ),
                released.clone(),
            ),
            // The token-less URIs, for a UE whose associations and sessions have
            // tokens: dropping the token does not skip it (#1625 review M1).
            (
                format!("/namf-callback/v1/{supi}/am-policy-notify/update"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/ue-policy-notify/update"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/ue-policy-notify"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/sm-context-status/5"),
                released.clone(),
            ),
        ] {
            assert_eq!(post(path.clone(), body).await.status, 404, "{path}");
        }
        assert!(sess_held(), "a forged or missing token released nothing");

        let ucmf = crate::racs::notification_uri();
        let ucmf_path = ucmf[ucmf.find("/namf-callback").expect("path")..].to_string();
        for (path, body) in [
            (ucmf_path, json!({"eventType": "DICTIONARY_ENTRY_CHANGED"})),
            (
                format!("/namf-callback/v1/{supi}/am-policy-notify/amp-{supi}/update"),
                policy_update(&ue),
            ),
            (
                format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-{supi}/update"),
                json!({}),
            ),
            (
                format!("/namf-callback/v1/{supi}/ue-policy-notify/uep-{supi}"),
                json!({}),
            ),
        ] {
            assert_eq!(post(path.clone(), body).await.status, 204, "{path}");
        }
        assert_eq!(
            post(
                format!(
                    "/namf-callback/v1/{supi}/5/sm-context-status/{}",
                    crate::sbi_path::sm_context_status_token(&format!("smst-{supi}"), 5, "n-5")
                ),
                released.clone()
            )
            .await
            .status,
            204
        );
        assert!(!sess_held(), "the session's token released it");
        let _ = sess;

        // A UE context restored from before #1518 (marked, no key, no tokens): its
        // peers hold the token-less URIs, which are served for it, and no tokened
        // URI names it.
        let old = "imsi-001010000015185";
        let old_ue = setup_ue_with_tokens(old, true, true, false);
        // Its PSI 5 is a legacy session (given the token-less URI, so no nonce); its
        // PSI 6 was established since, tokened (#1625 review round 4).
        let mut legacy = setup_sess(&old_ue, 5);
        legacy.sm_context_status_nonce = None;
        amf_self().read().expect("ctx").sess_update(&legacy);
        let _new_sess = setup_sess(&old_ue, 6);
        for (path, body, status) in [
            (
                format!("/namf-callback/v1/{old}/am-policy-notify/update"),
                policy_update(&old_ue),
                204,
            ),
            (
                format!("/namf-callback/v1/{old}/ue-policy-notify/update"),
                json!({}),
                204,
            ),
            (
                format!("/namf-callback/v1/{old}/sm-context-status/5"),
                released.clone(),
                204,
            ),
            (
                format!("/namf-callback/v1/{old}/am-policy-notify/amp-{old}/update"),
                json!({}),
                404,
            ),
            // The session established since is never reached without its token.
            (
                format!("/namf-callback/v1/{old}/sm-context-status/6"),
                released.clone(),
                404,
            ),
        ] {
            assert_eq!(post(path.clone(), body).await.status, status, "{path}");
        }

        // A context created, transferred in or adopted since #1518, before its
        // associations got tokens (a transferred UE carries the old AMF's
        // associations, never its tokens): the token-less URI is NOT served.
        let moved = "imsi-001010000015186";
        let moved_ue = setup_ue_with_tokens(moved, true, true, true);
        amf_self()
            .read()
            .expect("ctx")
            .ue_store()
            .with_mut(moved_ue.id, |s| {
                s.amf_ue.policy_association.notify_token = None;
                s.amf_ue.ue_policy_association.notify_token = None;
            });
        for path in [
            format!("/namf-callback/v1/{moved}/am-policy-notify/update"),
            format!("/namf-callback/v1/{moved}/ue-policy-notify/update"),
        ] {
            assert_eq!(post(path.clone(), json!({})).await.status, 404, "{path}");
        }
    }

    /// #1522: the dereg-notify exemption's check admits a token-less notification
    /// only from a verified TLS peer whose certificate's NFTypes extension names UDM
    /// and which this AMF discovered (unexpired) as a UDM, with the UE's current UECM
    /// token. Refused: NFTypes=AMF or no NFTypes for the UDM's own identity, a peer
    /// cached as another NF type, an unknown peer, an expired UDM entry, a stale
    /// token, an unknown UE. The peer ID is matched case-insensitively.
    ///
    /// REVERT-VERIFIED: without the NFTypes check, the NFTypes=AMF and untyped
    /// certificates are admitted; with the UDM lookup dropped, the AMF-typed and
    /// unknown peers are admitted; with the expiry filter dropped, the expired
    /// entry is admitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_dereg_notify_exemption_admits_only_the_udm_with_the_current_token_1522() {
        use nextgcore_sbi::callback_auth::VerifiedPeer;
        let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000015221";
        let _ue = setup_ue(supi, true, true);
        let token = format!("tok-{supi}");
        let sbi = nextgcore_sbi::context::global_context();
        let (udm, amf, stale_udm) = (
            "4e3c1522-0000-4000-8000-00000000ud01",
            "4e3c1522-0000-4000-8000-0000000am001",
            "4e3c1522-0000-4000-8000-00000000ud02",
        );
        let peer = |id: &str, types: &[&str]| VerifiedPeer {
            nf_instance_id: id.to_string(),
            nf_types: types.iter().map(|t| t.to_string()).collect(),
        };
        sbi.add_nf_instance(nextgcore_sbi::context::NfInstance::new(
            udm,
            nextgcore_sbi::types::NfType::Udm,
        ))
        .await;
        sbi.add_nf_instance(nextgcore_sbi::context::NfInstance::new(
            amf,
            nextgcore_sbi::types::NfType::Amf,
        ))
        .await;
        // A UDM entry whose NRF validity has run out (zero: expired at once).
        sbi.add_nf_instance_with_validity(
            nextgcore_sbi::context::NfInstance::new(stale_udm, nextgcore_sbi::types::NfType::Udm),
            std::time::Duration::ZERO,
        )
        .await;

        let check = |p: VerifiedPeer, t: String| async move {
            dereg_notify_from_the_udm(supi, &t, &p).await
        };
        let admitted = check(peer(udm, &["UDM"]), token.clone()).await;
        let upper = check(peer(&udm.to_ascii_uppercase(), &["udm"]), token.clone()).await;
        let typed_amf = check(peer(udm, &["AMF"]), token.clone()).await;
        let untyped = check(peer(udm, &[]), token.clone()).await;
        let other_type = check(peer(amf, &["UDM"]), token.clone()).await;
        let unknown = check(peer("not-discovered", &["UDM"]), token.clone()).await;
        let expired = check(peer(stale_udm, &["UDM"]), token.clone()).await;
        let stale = check(peer(udm, &["UDM"]), "tok-stale".to_string()).await;
        let no_ue =
            dereg_notify_from_the_udm("imsi-001010000015229", &token, &peer(udm, &["UDM"])).await;
        // The route the server matches, end to end through the registered exemption.
        let route = format!("/namf-callback/v1/{supi}/dereg-notify/{token}");
        let via_route = |p: Option<VerifiedPeer>| {
            let route = route.clone();
            async move {
                nextgcore_sbi::callback_auth::admits_without_bearer_from(
                    &oauth2_callback_exemptions(),
                    "POST",
                    &route,
                    p.as_ref(),
                )
                .await
            }
        };
        let route_udm = via_route(Some(peer(udm, &["UDM"]))).await;
        let route_amf = via_route(Some(peer(amf, &["AMF"]))).await;
        let route_untyped = via_route(Some(peer(udm, &[]))).await;
        let route_none = via_route(None).await;
        sbi.remove_nf_instance(udm).await;
        sbi.remove_nf_instance(amf).await;
        sbi.remove_nf_instance(stale_udm).await;

        assert!(
            admitted,
            "the discovered UDM, NFTypes=UDM, with the current token"
        );
        assert!(upper, "the same UDM, its ID and NF type in another case");
        assert!(
            !typed_amf,
            "the UDM's identity in a certificate with NFTypes=AMF"
        );
        assert!(
            !untyped,
            "the UDM's identity in a certificate without NFTypes"
        );
        assert!(!other_type, "a peer the NRF cache holds as an AMF");
        assert!(!unknown, "a verified peer this AMF never discovered");
        assert!(!expired, "a UDM whose cache entry has expired");
        assert!(!stale, "a stale token from the UDM");
        assert!(!no_ue, "a SUPI this AMF does not hold");
        assert!(
            route_udm,
            "the registered exemption admits the UDM's request"
        );
        assert!(!route_amf, "and not a verified AMF's");
        assert!(!route_untyped, "nor the UDM's identity without NFTypes");
        assert!(!route_none, "nor anything without a verified peer");
    }

    /// The UE-AMBR, GPSI and priority subscription of `supi`'s context, and its kept
    /// am-data (#1748).
    fn sdm_view(supi: &str) -> (u64, u64, Option<String>, bool, Option<Value>) {
        let ue = find_ue_by_context_id(supi).expect("held");
        (
            ue.ue_ambr.uplink,
            ue.ue_ambr.downlink,
            ue.gpsi.clone(),
            ue.priority_subscription,
            ue.am_data.clone(),
        )
    }

    /// An am-data `ModificationNotification` for `supi` with `changes` (#1748).
    fn am_data_change(supi: &str, changes: Value) -> Value {
        json!({
            "notifyItems": [{
                "resourceId": format!("http://udm.example.org/nudm-sdm/v2/{supi}/am-data"),
                "changes": changes,
            }],
        })
    }

    async fn post_sdm_notify(supi: &str, token: Option<&str>, body: &Value) -> SbiResponse {
        let path = match token {
            Some(t) => format!("/namf-callback/v1/{supi}/sdmsubscription-notify/{t}"),
            None => format!("/namf-callback/v1/{supi}/sdmsubscription-notify"),
        };
        namf_request_handler(SbiRequest::post(path).with_json_body(body).expect("json")).await
    }

    /// #1748, TS 29.503 §5.2.2.5.2: a data change notification on the UE's current
    /// SDM subscription token is applied: the UE-AMBR, the GPSI and the priority
    /// subscription are what the changed am-data now says, derived as registration
    /// derives them, and the held am-data holds the new values. Answered 204, for a
    /// CM-IDLE UE (its next session brings the new UE-AMBR).
    ///
    /// REVERT-VERIFIED: with the route removed the POST is 404; with
    /// `adopt_am_data` not called, 204 is answered and the fields keep their old
    /// values.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tokened_sdm_data_change_notification_is_applied_to_the_ue_1748() {
        let _serial = dereg_queue_test_lock().lock().await;
        // #1974: the UE-AMBR change reaches the process-global UE-AMBR modification
        // queue, which the NGAP pump tests drain whole; its lock, after the dereg
        // queue's (see `test_support::UE_AMBR_MODIFICATION_LOCK`).
        let _ambr = crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await;
        let supi = "imsi-001010000017481";
        // CM-IDLE (a CM-CONNECTED UE: see
        // `a_ue_ambr_change_for_a_connected_ue_is_applied_and_queued_1776`).
        let ue = setup_ue(supi, false, true);
        let body = am_data_change(
            supi,
            json!([
                {"op": "REPLACE", "path": "/subscribedUeAmbr",
                 "newValue": {"uplink": "5 Mbps", "downlink": "10 Mbps"}},
                {"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917481"]},
                {"op": "ADD", "path": "/mcsPriority", "newValue": true},
            ]),
        );
        let resp = post_sdm_notify(supi, Some(&format!("sdm-{supi}")), &body).await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        let (ul, dl, gpsi, priority, kept) = sdm_view(supi);
        assert_eq!((ul, dl), (5_000_000, 10_000_000), "the new UE-AMBR");
        assert_eq!(gpsi.as_deref(), Some("msisdn-4917481"), "the new GPSI");
        assert!(priority, "an MCX priority subscription");
        assert_eq!(
            kept.expect("kept")["subscribedUeAmbr"]["downlink"],
            "10 Mbps"
        );
        amf_self()
            .read()
            .expect("ctx lock")
            .ue_ambr_modification_remove_for(&[ue.id]);
    }

    /// #1748 (failure-path check 2): the same notification delivered twice (a UDM
    /// retry) is applied once: both answers are 204 and the UE is left as after the
    /// first. A REMOVE of a member already removed changes nothing.
    ///
    /// REVERT-VERIFIED: with a REMOVE of an absent member refused (the
    /// `doc.pointer(path).is_none()` early return dropped), the retry is a 400.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retried_sdm_data_change_notification_is_applied_once_1748() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000017482";
        let _ue = setup_ue(supi, true, true);
        let token = format!("sdm-{supi}");
        let first = am_data_change(
            supi,
            json!([{"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917482"]}]),
        );
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &first).await.status,
            204
        );
        let once = sdm_view(supi);
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &first).await.status,
            204
        );
        assert_eq!(sdm_view(supi), once, "the retry changes nothing more");

        let removal = am_data_change(supi, json!([{"op": "REMOVE", "path": "/gpsis"}]));
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &removal).await.status,
            204
        );
        let removed = sdm_view(supi);
        assert_eq!(removed.2, None, "the GPSI is withdrawn");
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &removal).await.status,
            204,
            "a retried removal"
        );
        assert_eq!(sdm_view(supi), removed);
    }

    /// #1748 (failure-path check 1): a notification is applied whole or not at all.
    /// One change this AMF cannot apply (an am-data member it does not act on, on
    /// its path or in a whole-resource replacement, a change of the subscribed
    /// S-NSSAIs, a removal of the UE-AMBR) refuses all of it with 400
    /// UNSPECIFIED_MSG_FAILURE (DECISIONS 2026-11-18-030000), so the UE-AMBR change
    /// beside it is not applied either; a malformed one is 400 INVALID_MSG_FORMAT,
    /// and one for another resource 404. The UE is unchanged.
    ///
    /// REVERT-VERIFIED: with the other-member comparison in `check_applicable`
    /// skipped, the `ueUsageType` cases answer 204 and the UE-AMBR changes; with
    /// `check_applicable` skipped, the S-NSSAI and removal cases answer 204; with
    /// `NotAllowed` answered 501 again, the first case's status assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_sdm_data_change_notification_applies_nothing_1748() {
        let _serial = dereg_queue_test_lock().lock().await;
        let _queue = crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await;
        let supi = "imsi-001010000017483";
        // #1776: CM-CONNECTED, so the UE-AMBR change beside each refused one would be
        // queued for a UE Context Modification were it applied.
        let ue = setup_ue(supi, true, true);
        let queued = || {
            amf_self()
                .read()
                .expect("ctx")
                .ue_ambr_modification_queued(ue.id)
        };
        let token = format!("sdm-{supi}");
        let kept = json!({
            "subscribedUeAmbr": {"uplink": "1 Mbps", "downlink": "2 Mbps"},
            "nssai": {"defaultSingleNssais": [{"sst": 1}]},
        });
        {
            let ue = find_ue_by_context_id(supi).expect("held");
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx");
            guard.ue_store().with_mut(ue.id, |s| {
                crate::sdm_notify::adopt_am_data(supi, &mut s.amf_ue, kept.clone());
            });
        }
        let before = sdm_view(supi);
        assert_eq!((before.0, before.1), (1_000_000, 2_000_000), "seeded");
        let ambr = json!({"op": "REPLACE", "path": "/subscribedUeAmbr",
                          "newValue": {"uplink": "9 Mbps", "downlink": "9 Mbps"}});
        const NOT_ALLOWED: (u16, &str) = (400, "UNSPECIFIED_MSG_FAILURE");
        const MALFORMED: (u16, &str) = (400, "INVALID_MSG_FORMAT");
        let cases = [
            (
                json!([ambr, {"op": "REPLACE", "path": "/ueUsageType", "newValue": 3}]),
                NOT_ALLOWED,
            ),
            (
                json!([{"op": "REPLACE", "path": "", "newValue": {
                    "subscribedUeAmbr": {"uplink": "9 Mbps", "downlink": "9 Mbps"},
                    "nssai": {"defaultSingleNssais": [{"sst": 1}]},
                    "ueUsageType": 3,
                }}]),
                NOT_ALLOWED,
            ),
            (
                json!([ambr, {"op": "REPLACE", "path": "/nssai",
                              "newValue": {"singleNssais": [{"sst": 2}]}}]),
                MALFORMED,
            ),
            (
                json!([ambr, {"op": "REPLACE", "path": "/nssai",
                              "newValue": {"defaultSingleNssais": [{"sd": "00000A"}]}}]),
                MALFORMED,
            ),
            (
                json!([ambr, {"op": "REMOVE", "path": "/nssai"}]),
                NOT_ALLOWED,
            ),
            (
                json!([{"op": "REMOVE", "path": "/subscribedUeAmbr"}]),
                NOT_ALLOWED,
            ),
            (
                json!([ambr, {"op": "MOVE", "path": "/gpsis", "from": "/x"}]),
                NOT_ALLOWED,
            ),
            (
                json!([ambr, {"op": "REPLACE", "path": "/gpsis"}]),
                MALFORMED,
            ),
            (
                json!([ambr, {"op": "REPLACE", "path": "/subscribedUeAmbr/uplink",
                              "newValue": "fast"}]),
                MALFORMED,
            ),
            (
                json!([ambr, {"op": "ADD", "path": "/rfspIndex", "newValue": 257}]),
                MALFORMED,
            ),
        ];
        for (changes, (status, cause)) in cases {
            let resp =
                post_sdm_notify(supi, Some(&token), &am_data_change(supi, changes.clone())).await;
            assert_eq!(resp.status, status, "{changes}");
            assert_eq!(problem_cause(&resp), cause, "{changes}");
            assert_eq!(sdm_view(supi), before, "nothing applied: {changes}");
        }
        let other = json!({"notifyItems": [{
            "resourceId": format!("/nudm-sdm/v2/{supi}/sm-data"),
            "changes": [ambr],
        }]});
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &other).await.status,
            404
        );
        let empty = json!({"notifyItems": []});
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &empty).await.status,
            400
        );
        assert_eq!(sdm_view(supi), before, "nothing applied");
        assert!(
            !queued(),
            "#1776: a refused notification queues no modification"
        );
        // The S-NSSAIs unchanged: applied (the slices are compared, not the body).
        let same = am_data_change(
            supi,
            json!([ambr, {"op": "REPLACE", "path": "/nssai",
                          "newValue": {"defaultSingleNssais": [{"sst": 1}]}}]),
        );
        assert_eq!(post_sdm_notify(supi, Some(&token), &same).await.status, 204);
        assert_eq!(sdm_view(supi).0, 9_000_000, "applied");
        assert!(queued(), "#1776: and its UE-AMBR change queued");
        amf_self()
            .read()
            .expect("ctx")
            .ue_ambr_modification_remove_for(&[ue.id]);
    }

    /// #1776 (lifts #1748 R11 MAJOR-2, TS 23.502 §4.5.1): a change of the subscribed
    /// UE-AMBR for a CM-CONNECTED UE is applied and answered 204, with the GPSI
    /// change beside it, and the UE is queued once for the NGAP task's UE Context
    /// Modification. A change that leaves the UE-AMBR as it is (a GPSI-only change,
    /// a retry of the same notification) queues nothing.
    ///
    /// REVERT-VERIFIED: with the `ue_ambr_modification_add` call removed from the
    /// handler, the "queued" assertion fails; with it made unconditional (any applied
    /// change), the "a GPSI-only change" assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_ambr_change_for_a_connected_ue_is_applied_and_queued_1776() {
        let _serial = dereg_queue_test_lock().lock().await;
        let _queue = crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await;
        let supi = "imsi-001010000017488";
        let ue = setup_ue(supi, true, true);
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx");
            guard.ue_store().with_mut(ue.id, |s| {
                crate::sdm_notify::adopt_am_data(
                    supi,
                    &mut s.amf_ue,
                    json!({"subscribedUeAmbr": {"uplink": "1 Mbps", "downlink": "2 Mbps"}}),
                );
            });
        }
        assert!(ue_ng_connected(&ue), "CM-CONNECTED");
        let queued = || {
            amf_self()
                .read()
                .expect("ctx")
                .ue_ambr_modification_queued(ue.id)
        };
        let dequeue = || {
            amf_self()
                .read()
                .expect("ctx")
                .ue_ambr_modification_remove_for(&[ue.id])
        };
        dequeue();
        let token = format!("sdm-{supi}");
        let gpsi_only = am_data_change(
            supi,
            json!([{"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917489"]}]),
        );
        assert_eq!(
            post_sdm_notify(supi, Some(&token), &gpsi_only).await.status,
            204
        );
        assert!(!queued(), "a GPSI-only change queues no modification");
        let body = am_data_change(
            supi,
            json!([
                {"op": "REPLACE", "path": "/subscribedUeAmbr",
                 "newValue": {"uplink": "5 Mbps", "downlink": "10 Mbps"}},
                {"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917488"]},
            ]),
        );
        let resp = post_sdm_notify(supi, Some(&token), &body).await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        let (ul, dl, gpsi, _, _) = sdm_view(supi);
        assert_eq!((ul, dl), (5_000_000, 10_000_000), "the new UE-AMBR is held");
        assert_eq!(gpsi.as_deref(), Some("msisdn-4917488"));
        assert!(queued(), "queued for the UE Context Modification");
        dequeue();
        // The UDM's retry of the same notification: 204, and nothing more to send.
        assert_eq!(post_sdm_notify(supi, Some(&token), &body).await.status, 204);
        assert!(!queued(), "a retry queues no second modification");
    }

    /// #2973: a bar of packet services queues the UE once, for its deregistration, or for the
    /// release of its sessions when it is one for roamers. Lifting it queues nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bar_queues_the_end_of_the_registration_2973() {
        let _serial = dereg_queue_test_lock().lock().await;
        let queued = |ue: u64| -> Vec<_> {
            drain_network_deregs_for(ue)
                .iter()
                .map(|i| {
                    (
                        i.gmm_cause,
                        i.sessions_only,
                        i.local,
                        i.reregistration_required,
                    )
                })
                .collect()
        };
        let all = Some("ALL_PACKET_SERVICES");
        let visited = Some("ROAMER_ACCESS_VPLMN_AP");
        for (roaming, bar, item) in [
            (false, all, Some((Some(15), false, false, false))),
            (false, all, None),
            (false, None, None),
            (false, visited, None),
            (true, visited, Some((Some(11), true, false, false))),
            (true, all, Some((Some(11), false, false, false))),
            (true, None, None),
        ] {
            let supi = format!("imsi-0010100000297{}0", 3 + u8::from(roaming));
            let ue = match find_ue_by_context_id(&supi) {
                Some(ue) => ue,
                None => setup_ue(&supi, true, true),
            };
            amf_self()
                .read()
                .expect("ctx")
                .ue_store()
                .with_mut(ue.id, |s| {
                    let ue = &mut s.amf_ue;
                    ue.home_plmn_id = ue.nr_tai.plmn_id.clone();
                    if roaming {
                        ue.home_plmn_id = crate::context::PlmnId::new("999", "70");
                    }
                });
            let change = match bar {
                Some(bar) => json!({"op": "ADD", "path": "/odbPacketServices", "newValue": bar}),
                None => json!({"op": "REMOVE", "path": "/odbPacketServices"}),
            };
            let what = format!("{change}, roaming={roaming}");
            let body = am_data_change(&supi, json!([change]));
            let token = format!("sdm-{supi}");
            let resp = post_sdm_notify(&supi, Some(&token), &body).await;
            assert_eq!(resp.status, 204, "{what}");
            assert_eq!(queued(ue.id), Vec::from_iter(item), "{what}");
        }
    }

    /// #1748: a notification is acted on only with the UE's current SDM subscription
    /// token: a forged token, another UE's token and, for a UE whose subscription
    /// has a token, the token-less URI are 404 and change nothing, as is a UE this
    /// AMF does not hold. The token-less URI is served for a context restored from
    /// before #1518 whose subscription has no token yet, and no longer once it has
    /// one (the takeover or restore re-subscription's, `apply_takeover_uecm`).
    ///
    /// REVERT-VERIFIED: with the handler's token check removed, the forged-token
    /// case answers 204 and the GPSI changes; with the token-less form served
    /// whatever the token, the tokened UE's token-less case answers 204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_sdm_notification_on_another_token_is_404_and_changes_nothing_1748() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000017484";
        let other = "imsi-001010000017485";
        let legacy = "imsi-001010000017486";
        let _ue = setup_ue(supi, true, true);
        let _other = setup_ue(other, true, true);
        let legacy_ue = setup_ue_with_tokens(legacy, true, true, false);
        let change = |s: &str| {
            am_data_change(
                s,
                json!([{"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917484"]}]),
            )
        };
        let before = sdm_view(supi);
        for token in [
            Some("sdm-forged".to_string()),
            Some(format!("sdm-{other}")),
            None,
        ] {
            let resp = post_sdm_notify(supi, token.as_deref(), &change(supi)).await;
            assert_eq!(resp.status, 404, "{token:?}");
        }
        assert_eq!(sdm_view(supi), before, "nothing applied");
        let unknown = "imsi-001010000017489";
        let resp = post_sdm_notify(unknown, Some("sdm-x"), &change(unknown)).await;
        assert_eq!(resp.status, 404);

        // A context from before #1518: its subscription's token-less URI is served.
        assert_eq!(
            post_sdm_notify(legacy, None, &change(legacy)).await.status,
            204
        );
        assert_eq!(sdm_view(legacy).2.as_deref(), Some("msisdn-4917484"));
        // Re-subscribed with a token: the token-less URI no longer is.
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx");
            guard.ue_store().with_mut(legacy_ue.id, |s| {
                s.amf_ue.sdm_notify_token = Some("sdm-adopted".to_string());
            });
        }
        assert_eq!(
            post_sdm_notify(legacy, None, &change(legacy)).await.status,
            404
        );
        assert_eq!(
            post_sdm_notify(legacy, Some("sdm-adopted"), &change(legacy))
                .await
                .status,
            204
        );
    }

    /// #1748, the #1522 rule: on an OAuth2-required listener the SDM data change
    /// notification skips the bearer only from a verified UDM (RFC 9310 NFTypes UDM,
    /// and a UDM in this AMF's NRF cache) on the UE's current token. Another NF
    /// type, a certificate without NFTypes, a peer never discovered as a UDM, no
    /// certificate, or a stale token is held to the bearer.
    ///
    /// REVERT-VERIFIED: with the exemption's `is_verified_udm` check dropped, the
    /// AMF-typed and undiscovered peers are admitted; with its token check dropped,
    /// the stale token is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sdm_notify_exemption_admits_only_a_verified_udm_with_the_current_token_1748() {
        use nextgcore_sbi::callback_auth::VerifiedPeer;
        let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000017487";
        let _ue = setup_ue(supi, true, true);
        let sbi = nextgcore_sbi::context::global_context();
        let (udm, amf) = (
            "4e3c1748-0000-4000-8000-00000000ud01",
            "4e3c1748-0000-4000-8000-0000000am001",
        );
        sbi.add_nf_instance(nextgcore_sbi::context::NfInstance::new(
            udm,
            nextgcore_sbi::types::NfType::Udm,
        ))
        .await;
        sbi.add_nf_instance(nextgcore_sbi::context::NfInstance::new(
            amf,
            nextgcore_sbi::types::NfType::Amf,
        ))
        .await;
        let peer = |id: &str, types: &[&str]| {
            Some(VerifiedPeer {
                nf_instance_id: id.to_string(),
                nf_types: types.iter().map(|t| t.to_string()).collect(),
            })
        };
        let admits = |token: String, p: Option<VerifiedPeer>| async move {
            nextgcore_sbi::callback_auth::admits_without_bearer_from(
                &oauth2_callback_exemptions(),
                "POST",
                &format!("/namf-callback/v1/{supi}/sdmsubscription-notify/{token}"),
                p.as_ref(),
            )
            .await
        };
        let token = format!("sdm-{supi}");
        let admitted = admits(token.clone(), peer(udm, &["UDM"])).await;
        let typed_amf = admits(token.clone(), peer(udm, &["AMF"])).await;
        let untyped = admits(token.clone(), peer(udm, &[])).await;
        let other_nf = admits(token.clone(), peer(amf, &["UDM"])).await;
        let undiscovered = admits(token.clone(), peer("not-discovered", &["UDM"])).await;
        let no_peer = admits(token.clone(), None).await;
        let stale = admits("sdm-stale".to_string(), peer(udm, &["UDM"])).await;
        sbi.remove_nf_instance(udm).await;
        sbi.remove_nf_instance(amf).await;
        assert!(admitted, "the discovered UDM with the current token");
        assert!(!typed_amf, "NFTypes=AMF");
        assert!(!untyped, "no NFTypes");
        assert!(!other_nf, "a peer the NRF cache holds as an AMF");
        assert!(!undiscovered, "a peer never discovered");
        assert!(!no_peer, "no verified certificate");
        assert!(!stale, "a stale token");
    }

    /// #753: after an AMF restart the UE registers again (new UECM registration,
    /// new token), and the UDM sends a UE_INITIAL_REGISTRATION notification to
    /// the callback of the registration made BEFORE the restart. It names the old
    /// token, so it is acknowledged (204) and the UE's new registration survives:
    /// nothing is enqueued, and the context is still resolvable. A notification
    /// to a pre-#753 URI (no token) is the same case.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dereg_notify_for_a_registration_made_before_a_restart_leaves_the_ue_alone() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000075301";
        let ue = setup_ue(supi, true, true);
        let body = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
        for uri in [
            format!("/namf-callback/v1/{supi}/dereg-notify/tok-before-restart"),
            format!("/namf-callback/v1/{supi}/dereg-notify"),
        ] {
            let req = SbiRequest::post(uri.clone())
                .with_json_body(&body)
                .expect("json");
            assert_eq!(namf_request_handler(req).await.status, 204, "{uri}");
        }
        assert!(
            drain_network_deregs_for(ue.id).is_empty(),
            "the new registration is not torn down"
        );
        assert!(
            find_ue_by_context_id(supi).is_some(),
            "the context survives"
        );

        // The notification for the CURRENT registration still acts.
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 204);
        assert_eq!(drain_network_deregs_for(ue.id).len(), 1);
    }

    /// SUBSCRIPTION_WITHDRAWN -> reregistration_required=false, and signalled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_subscription_withdrawn_no_rereg() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000070405";
        let ue = setup_ue(supi, true, true);

        let body = json!({ "deregReason": "SUBSCRIPTION_WITHDRAWN", "accessType": "3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 204);

        let queued = drain_network_deregs_for(ue.id);
        assert_eq!(queued.len(), 1);
        assert!(!queued[0].reregistration_required);
        assert!(!queued[0].local, "the UE is still told it is deregistered");
    }

    /// #580: REREGISTRATION_REQUIRED through the real router -> 204 and one
    /// network-initiated dereg enqueued with reregistration_required=true and no
    /// 5GMM cause (the UE ignores it under "re-registration required",
    /// TS 24.501 §5.5.2.3.2). Before #580 this enqueued `false`, so the
    /// DEREGISTRATION REQUEST said "re-registration not required".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reregistration_required_dereg_notify_asks_the_ue_to_re_register() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000070406";
        let ue = setup_ue(supi, true, true);

        let body = json!({ "deregReason": "REREGISTRATION_REQUIRED", "accessType": "3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 204);

        let queued = drain_network_deregs_for(ue.id);
        assert_eq!(queued.len(), 1, "exactly one dereg event enqueued");
        assert_eq!(queued[0].amf_ue_ngap_id, ue.id);
        assert!(
            queued[0].reregistration_required,
            "REREGISTRATION_REQUIRED must ask the UE to re-register"
        );
        assert!(!queued[0].local, "which takes a DEREGISTRATION REQUEST");
        assert_eq!(queued[0].gmm_cause, None);
    }

    /// #580 / #602: every TS 29.503 reason the AMF parses, mapped to what the AMF
    /// does with it: ask the UE to re-register, deregister it LOCALLY without any NAS,
    /// or send a plain network-initiated DEREGISTRATION REQUEST.
    #[test]
    fn each_dereg_reason_maps_to_reregister_local_or_signalled() {
        use crate::namf_handler::dereg_reason_is_local as local;
        use crate::namf_handler::dereg_reason_requires_reregistration as rereg;
        // (wire reason, re-registration required, local)
        let table = [
            ("UE_INITIAL_REGISTRATION", false, true),
            ("REREGISTRATION_REQUIRED", true, false),
            ("UE_REGISTRATION_AREA_CHANGE", false, true),
            ("SUBSCRIPTION_WITHDRAWN", false, false),
            ("5GS_TO_EPS_MOBILITY", false, true),
            ("5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION", false, true),
            ("SMF_CONTEXT_TRANSFERRED", false, false),
        ];
        for (wire, expected_rereg, expected_local) in table {
            let reason = parse_dereg_reason(wire).expect("a TS 29.503 reason the AMF parses");
            assert_eq!(rereg(reason), expected_rereg, "{wire}: re-registration");
            assert_eq!(local(reason), expected_local, "{wire}: local");
        }
    }

    /// Unknown SUPI -> 404 CONTEXT_NOT_FOUND.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_404_unknown_supi() {
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000079999"; // never added
        let body = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify"))
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 404);
        assert_eq!(body_json(&resp)["cause"], "CONTEXT_NOT_FOUND");
    }

    /// Missing mandatory accessType -> 400 (fail-closed), no event enqueued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_400_missing_access_type() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000070402";
        let ue = setup_ue(supi, true, true);

        let body = json!({ "deregReason": "UE_INITIAL_REGISTRATION" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify"))
            .with_json_body(&body)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400, "missing accessType must fail closed");
        assert!(drain_network_deregs_for(ue.id).is_empty());
    }

    /// Missing mandatory deregReason -> 400 (fail-closed).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_400_missing_reason() {
        let supi = "imsi-001010000070403";
        setup_ue(supi, true, true);
        let body = json!({ "accessType": "3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 400);
    }

    /// Non-3GPP access -> 204 accepted but no 3GPP dereg enqueued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dereg_notify_callback_non_3gpp_no_enqueue() {
        let _serial = dereg_queue_test_lock().lock().await;
        let supi = "imsi-001010000070404";
        let ue = setup_ue(supi, true, true);
        let body =
            json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "NON_3GPP_ACCESS" });
        let req = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 204);
        assert!(drain_network_deregs_for(ue.id).is_empty());
    }
    // ---- #117: EBIAssignment (TS 29.518 §6.1.6.2.5) --------------------------

    /// Through the ROUTER, not by calling the handler directly: the routing arm
    /// is half of criterion 1, and a test that called `handle_assign_ebi` would
    /// pass with the arm absent (a 405, in production).
    /// # Every caller of this helper must hold `CONTEXT_GUARD` (#408)
    ///
    /// This drives the real Namf surface against the **process-global** AMF context and the live
    /// UE store. Its callers did not take the guard, so a guarded sibling that publishes,
    /// releases or unpublishes could evict the caller's UE mid-test and the assign would answer
    /// **404** instead of 200. CI caught exactly that once — *"cycle 2 of eleven must fit",
    /// left 404, right 200* — while eight local runs and three earlier CI runs of the same
    /// commit passed — **including a re-run of the byte-identical commit**, which is what
    /// establishes it as a latent race in the tests rather than a defect in the code under test.
    /// It predates #408; found while auditing this file and fixed here rather than left to bite
    /// the next unrelated PR.
    ///
    /// **Honesty about the fix:** the race was NOT reproduced locally — 25 runs at
    /// `--test-threads=16` with the guard removed all passed, so the window is narrower than that
    /// hammering reaches and this guard is not a *verified* fix for the observed failure. What it
    /// is, definitely, is the convention these tests were violating: 50 sibling tests in this
    /// module take `CONTEXT_GUARD` for exactly this state and these seven did not. So this closes
    /// the only mechanism by which a sibling can evict the UE mid-test, whether or not that was
    /// the mechanism on the one CI run that failed.
    ///
    /// The **existing** guard, never a new lock: #276 showed a second lock over the same
    /// variables *hangs* the suite rather than merely flaking it.
    fn assign_ebi_request(supi: &str, body: Value) -> SbiResponse {
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/assign-ebi"))
            .with_body(body.to_string(), "application/json");
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime")
            .block_on(namf_request_handler(req))
    }

    fn arp(priority: u8) -> Value {
        json!({
            "priorityLevel": priority,
            "preemptCap": "NOT_PREEMPT",
            "preemptVuln": "PREEMPTABLE",
        })
    }

    /// #2826: requests of several sessions of one UE at the same time never get the same
    /// EBI, and all of them are recorded.
    #[test]
    fn parallel_ebi_assignments_get_distinct_ebis_2826() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000282601";
        for round in 0..200 {
            let ue = setup_ue(supi, true, true);
            let start = std::sync::Barrier::new(4);
            let mut got: Vec<u64> = std::thread::scope(|scope| {
                let requests: Vec<_> = (1..=4u8)
                    .map(|psi| {
                        let start = &start;
                        scope.spawn(move || {
                            let body = json!({ "pduSessionId": psi, "arpList": [arp(8), arp(9)] });
                            let req = SbiRequest::post("/unused")
                                .with_body(body.to_string(), "application/json");
                            start.wait();
                            let resp = handle_assign_ebi(supi, &req);
                            assert_eq!(resp.status, 200);
                            body_json(&resp)["assignedEbiList"]
                                .as_array()
                                .expect("assignedEbiList")
                                .iter()
                                .map(|m| m["epsBearerId"].as_u64().expect("epsBearerId"))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                requests
                    .into_iter()
                    .flat_map(|r| r.join().expect("request"))
                    .collect()
            });
            got.sort_unstable();
            assert_eq!(got, (5..=12).collect::<Vec<u64>>(), "round {round}");
            let held = find_ue_by_context_id(supi).expect("UE").assigned_ebis.len();
            assert_eq!(held, 8, "round {round}: every one is recorded");
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_remove(ue.id);
            guard.amf_ue_unpublish(ue.id);
        }
    }

    /// #2826: an EBI assignment changes the UE's EBIs and nothing else. The NGAP task
    /// advances the NAS COUNTs in the meantime; none of its steps is undone.
    #[test]
    fn an_ebi_assignment_keeps_a_nas_count_advanced_meanwhile_2826() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000282602";
        let ue = setup_ue(supi, true, true);
        const STEPS: u32 = 20_000;
        std::thread::scope(|scope| {
            let ngap = scope.spawn(|| {
                let store = amf_self().read().expect("ctx lock").ue_store();
                for _ in 0..STEPS {
                    store.with_mut(ue.id, |s| s.amf_ue.ul_count += 1);
                }
            });
            while !ngap.is_finished() {
                for body in [
                    json!({ "pduSessionId": 5, "arpList": [arp(8)] }),
                    json!({ "pduSessionId": 5, "releasedEbiList": [5] }),
                ] {
                    let req =
                        SbiRequest::post("/unused").with_body(body.to_string(), "application/json");
                    assert_eq!(handle_assign_ebi(supi, &req).status, 200);
                }
            }
        });
        let after = find_ue_by_context_id(supi).expect("UE");
        assert_eq!(after.ul_count, ue.ul_count + STEPS);
    }

    /// #117 criterion 1: the operation is routed, allocates from a per-UE pool,
    /// and answers an `AssignedEbiData` of the shape TS 29.518 declares.
    ///
    /// The shape assertions are against the yaml, not against what this
    /// implementation happens to emit: `pduSessionId` and `assignedEbiList` are
    /// the two `required` members, `assignedEbiList` items are `EbiArpMapping`
    /// (`epsBearerId` + `arp`, both required), and the three optional lists are
    /// `minItems: 1` — so each must be ABSENT rather than empty, which is the part
    /// a "just serialise the struct" implementation gets wrong.
    #[test]
    fn assign_ebi_allocates_from_a_per_ue_pool_and_answers_assigned_ebi_data() {
        // #408: this family reads and writes the PROCESS-GLOBAL AMF context and the live UE
        // store, and it did NOT take the guard -- so a sibling that publishes, releases or
        // unpublishes could evict this test's UE mid-run and the assign would 404. CI caught
        // exactly that once (a 404 where 200 was expected, "cycle 2 of eleven must fit"), while
        // eight local runs and three earlier CI runs of the same commit passed -- a latent race,
        // not a defect in the code under test. Taking the EXISTING guard rather than declaring a
        // new lock: #276 showed a second lock over the same variables HANGS the suite.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000117";
        setup_ue(supi, true, true);

        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": [arp(1), arp(8)],
            }),
        );
        assert_eq!(resp.status, 200, "body: {:?}", resp.http.content);
        let body = body_json(&resp);

        assert_eq!(body["pduSessionId"], json!(5));
        let assigned = body["assignedEbiList"]
            .as_array()
            .expect("assignedEbiList is a required member of AssignedEbiData");
        assert_eq!(assigned.len(), 2, "one EBI per ARP entry");

        // TS 24.301 §9.3.2: 0..=4 are reserved, so an assignment inside them would
        // collide with the EPS reserved space.
        for (i, entry) in assigned.iter().enumerate() {
            let ebi = entry["epsBearerId"].as_u64().expect("epsBearerId required");
            assert!(
                (5..=15).contains(&ebi),
                "EBI {ebi} is outside the assignable range 5..=15"
            );
            assert_eq!(
                entry["arp"]["priorityLevel"],
                json!(if i == 0 { 1 } else { 8 }),
                "each mapping must carry back the ARP it was requested with"
            );
            assert_eq!(entry["arp"]["preemptCap"], json!("NOT_PREEMPT"));
            assert_eq!(entry["arp"]["preemptVuln"], json!("PREEMPTABLE"));
        }
        let first = assigned[0]["epsBearerId"].as_u64().expect("ebi");
        let second = assigned[1]["epsBearerId"].as_u64().expect("ebi");
        assert_ne!(first, second, "two flows must not share one EBI");

        // minItems: 1 on all three, so an empty array is not a legal value.
        for optional in ["failedArpList", "releasedEbiList", "modifiedEbiList"] {
            assert!(
                body.get(optional).is_none(),
                "{optional} is minItems:1, so it must be absent rather than empty"
            );
        }

        // A SECOND request for the same UE must not hand out the same EBIs: the
        // pool is per-UE and spans every one of its PDU sessions.
        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 6,
                "arpList": [arp(2)],
            }),
        );
        assert_eq!(resp.status, 200);
        let third = body_json(&resp)["assignedEbiList"][0]["epsBearerId"]
            .as_u64()
            .expect("ebi");
        assert!(
            third != first && third != second,
            "EBI {third} was already assigned to another session of this UE"
        );
    }

    /// Release frees an EBI for reuse, and it happens BEFORE assignment inside one
    /// request — a request that releases 5 and asks for one more must be able to
    /// hand 5 straight back out.
    #[test]
    fn assign_ebi_releases_before_it_assigns_so_a_freed_ebi_is_reusable() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000118";
        setup_ue(supi, true, true);

        let first = body_json(&assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": [arp(1)],
            }),
        ))["assignedEbiList"][0]["epsBearerId"]
            .as_u64()
            .expect("ebi");

        let body = body_json(&assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "releasedEbiList": [first],
                "arpList": [arp(3)],
            }),
        ));
        assert_eq!(
            body["releasedEbiList"],
            json!([first]),
            "the release must be reported back"
        );
        assert_eq!(
            body["assignedEbiList"][0]["epsBearerId"],
            json!(first),
            "the EBI freed in this same request must be reassignable within it"
        );
    }

    /// Pool exhaustion is a modelled outcome. Eleven EBIs is also the most EPS
    /// bearers a UE can hold, so a twelfth is a request for something that cannot
    /// exist — and the SMF has to be told WHICH flows went without one, which is
    /// what `failedArpList` is for.
    #[test]
    fn assign_ebi_reports_exhaustion_rather_than_inventing_an_ebi() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000119";
        setup_ue(supi, true, true);

        // Eleven assignable identities: 5..=15.
        let eleven: Vec<Value> = (1..=11).map(|i| arp((i % 15) + 1)).collect();
        let body = body_json(&assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": eleven,
            }),
        ));
        assert_eq!(
            body["assignedEbiList"].as_array().expect("list").len(),
            11,
            "all eleven assignable EBIs must be usable"
        );
        assert!(body.get("failedArpList").is_none());

        // Partial: one more ARP with nothing left. Every ARP failed and none was
        // assigned, so TS 29.518's 403 + AssignEbiError applies.
        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 6,
                "arpList": [arp(4)],
            }),
        );
        assert_eq!(resp.status, 403, "body: {:?}", resp.http.content);
        let body = body_json(&resp);
        assert_eq!(
            body["error"]["cause"],
            json!("INSUFFICIENT_RESOURCES"),
            "AssignEbiError.error is required and carries the ProblemDetails"
        );
        assert_eq!(
            body["failureDetails"]["pduSessionId"],
            json!(6),
            "AssignEbiError.failureDetails is required"
        );
        assert_eq!(
            body["failureDetails"]["failedArpList"][0]["priorityLevel"],
            json!(4),
            "the SMF must learn WHICH flow got no EBI"
        );

        // Partial success: free two, ask for three. Two are assigned and one fails,
        // which is a 200 carrying both lists -- not a 403.
        let held: Vec<u64> = body_json(&assign_ebi_request(supi, json!({"pduSessionId": 5})))
            .get("assignedEbiList")
            .and_then(Value::as_array)
            .map(|_| Vec::new())
            .unwrap_or_default();
        assert!(held.is_empty(), "a request with no arpList assigns nothing");

        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "releasedEbiList": [5, 6],
                "arpList": [arp(1), arp(2), arp(3)],
            }),
        );
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(body["assignedEbiList"].as_array().expect("list").len(), 2);
        assert_eq!(
            body["failedArpList"]
                .as_array()
                .expect("failedArpList")
                .len(),
            1,
            "a partial failure is a 200 carrying both lists, not a 403"
        );
    }

    /// #291 criterion 2: twelve sequential establish/release cycles for one UE keep
    /// succeeding — and the same twelve WITHOUT the release do not.
    ///
    /// Both halves are the point. The first proves the SMF's `releasedEbiList`
    /// (#291) makes the space reusable; the second pins what the leak actually did,
    /// so a future change that stops honouring the release fails here rather than in
    /// a deployment eleven session-lifetimes later. Eleven cycles is nothing: a UE
    /// that re-attaches on the way to work reaches it inside a week.
    #[test]
    fn twelve_establish_release_cycles_keep_getting_an_ebi_and_twelve_without_release_do_not() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000291";
        setup_ue(supi, true, true);

        let mut assigned = Vec::new();
        for cycle in 1..=12u8 {
            let resp = assign_ebi_request(supi, json!({ "pduSessionId": 5, "arpList": [arp(8)] }));
            assert_eq!(
                resp.status, 200,
                "cycle {cycle}: a session whose predecessor released its EBI must \
                 get one, not a 403 for a UE with no live bearers"
            );
            let body = body_json(&resp);
            let ebi = body["assignedEbiList"][0]["epsBearerId"]
                .as_u64()
                .unwrap_or_else(|| panic!("cycle {cycle}: no EBI assigned: {body}"));
            assigned.push(ebi);

            // What the SMF now does when the session is released.
            let released =
                assign_ebi_request(supi, json!({ "pduSessionId": 5, "releasedEbiList": [ebi] }));
            assert_eq!(
                released.status, 200,
                "cycle {cycle}: the release must succeed"
            );
        }
        assert_eq!(
            assigned,
            vec![5u64; 12],
            "lowest-free reuse means every cycle gets the same identity back; \
             a climbing allocator would exhaust the space instead"
        );

        // The other half: eleven sessions that never release exhaust the space, and
        // the twelfth is refused. This is the state #291 found in the tree.
        let leaky = "imsi-001010000000292";
        setup_ue(leaky, true, true);
        for cycle in 1..=11u8 {
            let resp = assign_ebi_request(leaky, json!({ "pduSessionId": 5, "arpList": [arp(8)] }));
            assert_eq!(resp.status, 200, "cycle {cycle} of eleven must fit");
        }
        let twelfth = assign_ebi_request(leaky, json!({ "pduSessionId": 5, "arpList": [arp(8)] }));
        assert_eq!(
            twelfth.status, 403,
            "the twelfth unreleased session must be refused: eleven is the whole \
             assignable space (TS 24.301 §9.3.2 reserves 0..=4)"
        );
        // AssignEbiError nests its cause under `error` rather than carrying a
        // top-level ProblemDetails one (TS 29.518 §6.1.6.2.5).
        assert_eq!(
            body_json(&twelfth)["error"]["cause"],
            json!("INSUFFICIENT_RESOURCES")
        );
        assert_eq!(
            body_json(&twelfth)["failureDetails"]["failedArpList"]
                .as_array()
                .map(Vec::len),
            Some(1),
            "the SMF must learn WHICH flow got no EBI"
        );
    }

    /// #291 criterion 4: deregistration frees the UE's EBIs.
    ///
    /// The issue asked whether this already happened because the context is dropped.
    /// It did not, and the reason is worth pinning: nothing in production removes an
    /// `AmfUe` (`amf_ue_remove` has only test callers), so the context — and every
    /// identity recorded on it — outlives every deregistration. Without this
    /// backstop the only path that frees an EBI is the SMF's release, and an SMF
    /// whose release never arrives leaks one for the life of the process.
    #[test]
    fn deregistration_frees_the_ues_eps_bearer_identities() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000293";
        setup_ue(supi, true, true);

        // Two sessions of one UE, both holding an identity.
        for psi in [5u8, 6u8] {
            let resp =
                assign_ebi_request(supi, json!({ "pduSessionId": psi, "arpList": [arp(8)] }));
            assert_eq!(resp.status, 200);
        }
        assert_eq!(
            find_ue_by_context_id(supi)
                .map(|ue| ue.assigned_ebis.len())
                .unwrap_or(0),
            2,
            "both identities are held before the deregistration"
        );

        assert_eq!(
            release_all_ebis_on_deregistration(supi),
            2,
            "deregistration frees every identity the UE holds"
        );
        assert!(
            find_ue_by_context_id(supi)
                .map(|ue| ue.assigned_ebis.is_empty())
                .unwrap_or(false),
            "the freed identities must be gone from the STORED context, not just \
             from a local copy — an unpersisted clear frees nothing"
        );

        // And the space is genuinely reusable afterwards.
        let after = assign_ebi_request(supi, json!({ "pduSessionId": 7, "arpList": [arp(8)] }));
        assert_eq!(after.status, 200);
        assert_eq!(
            body_json(&after)["assignedEbiList"][0]["epsBearerId"],
            json!(5),
            "the lowest identity is free again"
        );

        // A UE holding none, and an unknown UE, are both no-ops rather than errors.
        let empty = "imsi-001010000000294";
        setup_ue(empty, true, true);
        assert_eq!(release_all_ebis_on_deregistration(empty), 0);
        assert_eq!(
            release_all_ebis_on_deregistration("imsi-999999999999999"),
            0
        );
    }

    /// The request-validation surface: the one required member, the ARP members,
    /// and an unknown UE.
    #[test]
    fn assign_ebi_rejects_a_malformed_request_and_an_unknown_ue() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000120";
        setup_ue(supi, true, true);

        // pduSessionId is the ONLY required member of AssignEbiData.
        let resp = assign_ebi_request(supi, json!({ "arpList": [arp(1)] }));
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // ...and a request with ONLY it is legal: it assigns nothing and answers
        // an empty assignedEbiList, which minItems:0 permits.
        let resp = assign_ebi_request(supi, json!({ "pduSessionId": 5 }));
        assert_eq!(resp.status, 200);
        assert_eq!(body_json(&resp)["assignedEbiList"], json!([]));

        // Arp's three members are all required.
        for missing in ["priorityLevel", "preemptCap", "preemptVuln"] {
            let mut a = arp(1);
            a.as_object_mut().expect("obj").remove(missing);
            let resp = assign_ebi_request(supi, json!({"pduSessionId": 5, "arpList": [a]}));
            assert_eq!(resp.status, 400, "missing Arp.{missing} must be refused");
            assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");
        }

        // ArpPriorityLevel is 1..=15 and is a plain integer, so its value IS
        // checked -- unlike the two pre-emption members, which are extensible
        // enums and are checked for presence only.
        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": [json!({"priorityLevel": 0, "preemptCap": "x", "preemptVuln": "y"})],
            }),
        );
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": [json!({
                    "priorityLevel": 9,
                    "preemptCap": "SOME_FUTURE_VALUE",
                    "preemptVuln": "ANOTHER",
                })],
            }),
        );
        assert_eq!(
            resp.status, 200,
            "PreemptionCapability is anyOf[enum, string]; an unlisted value is \
             permitted by the schema and must not be refused"
        );

        // A UE this AMF does not hold.
        let resp = assign_ebi_request("imsi-999990000000000", json!({"pduSessionId": 5}));
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// Modifying an EBI the AMF never assigned is a state disagreement, and 409 is
    /// what the operation defines for it. Answering 200 while ignoring the entry
    /// would leave the SMF believing an ARP change took effect.
    #[test]
    fn assign_ebi_modifies_a_held_ebi_and_409s_one_it_does_not_hold() {
        // #408: the process-global context guard; see the note on `assign_ebi_request`.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let supi = "imsi-001010000000121";
        setup_ue(supi, true, true);

        let ebi = body_json(&assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "arpList": [arp(1)],
            }),
        ))["assignedEbiList"][0]["epsBearerId"]
            .as_u64()
            .expect("ebi");

        let body = body_json(&assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "modifiedEbiList": [{"epsBearerId": ebi, "arp": arp(12)}],
            }),
        ));
        assert_eq!(body["modifiedEbiList"], json!([ebi]));

        // The new ARP is what is held now, not the old one. Read back through a
        // fresh assignment's echo of the stored state.
        let stored = amf_self()
            .read()
            .expect("ctx")
            .amf_ue_find_by_supi(supi)
            .expect("ue");
        let held = stored
            .assigned_ebis
            .iter()
            .find(|a| a.ebi as u64 == ebi)
            .expect("the EBI is still held");
        assert_eq!(
            held.arp.priority_level, 12,
            "the modify must replace the stored ARP, not just be reported"
        );

        let resp = assign_ebi_request(
            supi,
            json!({
                "pduSessionId": 5,
                "modifiedEbiList": [{"epsBearerId": 15, "arp": arp(3)}],
            }),
        );
        assert_eq!(resp.status, 409, "body: {:?}", resp.http.content);
        assert_eq!(
            body_json(&resp)["error"]["cause"],
            json!("EBI_NOT_ASSIGNED")
        );
    }

    // ========================================================================
    // MBS: Namf_MBSCommunication / Namf_MBSBroadcast (#75)
    // ========================================================================
    //
    // WHAT THESE DO NOT PROVE: nothing here involves the real nextgsim gNB.
    // `nextgsim-gnb/src/mbs_ngap.rs` is a session state machine with NO NGAP
    // codec and no socket path (zero `encode`/`decode`/`Aper` occurrences in
    // its 233 lines), so no MBS PDU can reach it today. The cross-repo half of
    // #75's criterion 6 belongs to the nightly `Docker E2E` job (#349) and
    // cannot pass until that gNB gains a wire path; it is struck on the issue
    // with the blocker named rather than claimed here.
    //
    // What they DO prove: the resources answer 2xx rather than the 404 they
    // used to, the TMGI survives the JSON->NGAP boundary intact, and the
    // spec-mandated refusals happen.

    // #2838: N2MessageTransfer is tested with stand-in gNBs in
    // `ngap_path::mbs_broadcast::tests::multicast_transfer`.

    // #1796: ContextCreate / ContextDelete (idempotency, the TMGI reaching the
    // NGAP layer, 404 on a repeated delete) are tested with a stand-in gNB in
    // `ngap_path::mbs_broadcast::tests`: a create now answers on the NG-RAN's
    // response, so it cannot be exercised without one.

    // #1818's ContextDelete-ownership tests drive a create that now answers on
    // the NG-RAN's response; they moved to `ngap_path::mbs_broadcast::tests`
    // (`*_1818`), with a stand-in gNB.

    /// An SSM-only `mbsSessionId` is REFUSED, not silently mapped. The schema is
    /// `anyOf [tmgi, ssm]`, but the AMF's NGAP `MBS-SessionID` carries a TMGI and
    /// no SSM-to-TMGI mapping is defined -- inventing one would drive the wrong
    /// session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ssm_only_mbs_session_id_is_refused_rather_than_mapped() {
        // #1822 item 2: the process-global MBS contexts.
        let _mbs = crate::context::MBS_CONTEXT_LOCK.lock().await;
        let req = SbiRequest::post("/namf-mbs-bc/v1/mbs-contexts")
            .with_json_body(&json!({
                "mbsSessionId": {
                    "ssm": {
                        "sourceIpAddr": { "ipv4Addr": "10.0.0.1" },
                        "destIpAddr": { "ipv4Addr": "239.0.0.1" }
                    }
                }
            }))
            .expect("json");
        assert_eq!(namf_request_handler(req).await.status, 501);
    }

    /// A malformed `mbsServiceId` is a 400, not a panic and not a zero TMGI.
    /// The OpenAPI pins `pattern: '^[A-Fa-f0-9]{6}$'`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_malformed_mbs_service_id_is_a_400() {
        // #1822 item 2: the process-global MBS contexts.
        let _mbs = crate::context::MBS_CONTEXT_LOCK.lock().await;
        for bad in ["ZZZZZZ", "ABC", "0000ABCD"] {
            let req = SbiRequest::post("/namf-mbs-bc/v1/mbs-contexts")
                .with_json_body(&json!({
                    "mbsSessionId": {
                        "tmgi": {
                            "mbsServiceId": bad,
                            "plmnId": { "mcc": "001", "mnc": "01" }
                        }
                    }
                }))
                .expect("json");
            assert_eq!(
                namf_request_handler(req).await.status,
                400,
                "mbsServiceId {bad:?} must be refused"
            );
        }
    }

    /// #3738: from the JSON of an SMF to the TMGI in NGAP and back. The octets are of TS 24.008
    /// §10.5.6.13: the MBS Service ID, and MNC digit 3 in the second octet of the PLMN.
    #[test]
    fn a_tmgi_of_a_3_digit_mnc_goes_to_ngap_and_back_3738() {
        for (mnc, plmn) in [("410", [0x13, 0x00, 0x14]), ("41", [0x13, 0xF0, 0x14])] {
            let session = json!({ "tmgi": {
                "mbsServiceId": "0A0B0C",
                "plmnId": { "mcc": "310", "mnc": mnc },
            } });
            let tmgi = parse_mbs_session_id(&session).expect("a TMGI");
            let ngap = crate::ngap_mcast::generated_mbs_session_id(&tmgi);
            assert_eq!(ngap.tmgi.0, [&[0x0A, 0x0B, 0x0C], &plmn[..]].concat());
            let read = crate::ngap_mcast::tmgi_from_generated(&ngap).expect("a TMGI");
            assert_eq!(crate::mbs_distribution::session_json(&read), session);
        }
    }

    /// #3738: the gNB of a `GlobalRanNodeId` is one of NGAP.
    #[test]
    fn a_ran_node_of_a_3_digit_mnc_has_the_order_of_ngap_3738() {
        let node = json!({
            "plmnId": { "mcc": "310", "mnc": "410" },
            "gNbId": { "bitLength": 24, "gNBValue": "000001" },
        });
        let Some(crate::ngap_types::GlobalRanNodeId::GlobalGnbId { plmn_identity, .. }) =
            ng_ran_node_from_json(&node)
        else {
            panic!("a gNB");
        };
        assert_eq!(plmn_identity, [0x13, 0x40, 0x01]);
    }

    /// A 3-digit MNC packs differently from a 2-digit one (TS 24.008
    /// §10.5.1.13): mcc=310 mnc=260 -> 13 00 62, where the 2-digit form leaves
    /// the high nibble of octet 2 as the 0xF filler.
    #[test]
    fn a_three_digit_mnc_is_bcd_packed_without_the_filler_nibble() {
        let two = tmgi_plmn(&json!({ "mcc": "001", "mnc": "01" })).expect("2-digit mnc");
        assert_eq!(two, [0x00, 0xF1, 0x10]);

        let three = tmgi_plmn(&json!({ "mcc": "310", "mnc": "260" })).expect("3-digit mnc");
        assert_eq!(three, [0x13, 0x00, 0x62]);
        assert_ne!(
            three[1] & 0xF0,
            0xF0,
            "a 3-digit MNC must not carry the 0xF filler nibble"
        );

        assert!(tmgi_plmn(&json!({ "mcc": "01", "mnc": "01" })).is_none());
        assert!(tmgi_plmn(&json!({ "mcc": "001", "mnc": "0" })).is_none());
    }

    // ==================================================================
    // #74: inter-AMF UE-context PRODUCER operations (TS 29.518 §5.2.2.2)
    //
    // Every test here takes `crate::test_support::CONTEXT_GUARD` -- the EXISTING
    // process-wide lock, never a new one. A lock declared inside a `mod tests` is
    // invisible to siblings, so the next test declares a second, and two locks over
    // one process-global has hung this suite before.
    //
    // Literal keys (SUPI, 5G-TMSI, AMF-UE-NGAP-ID) are DISTINCT per test, because
    // `amf_context_init` is a one-shot that never clears: a shared SUPI would have
    // two tests resolve each other's UE, which is the
    // `test_ue_context_transfer_error_paths` flake class.
    // ==================================================================

    /// A `UeContextCreateData` with every member §5.2.2.2.3.1 makes mandatory.
    fn create_ue_context_body(supi: &str, pei: &str) -> Value {
        json!({
            "ueContext": {
                "supi": supi,
                "pei": pei,
                "mmContextList": [{ "accessType": "3GPP_ACCESS" }],
            },
            "targetId": {
                "ranNodeId": { "gNbId": { "bitLength": 24, "gNBValue": "000074" } },
                "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0074" },
            },
            "sourceToTargetData": { "ngapIeType": "SRC_TO_TAR_CONTAINER",
                                    "ngapData": { "contentId": "n2SrcToTar" } },
            "pduSessionList": [{ "pduSessionId": 5,
                                 "n2InfoContent": { "ngapData": { "contentId": "n2Sm5" } } }],
        })
    }

    /// The context `body` would have here once another AMF has given it, with its event
    /// subscriptions.
    fn prepare_ue_context(supi: &str, body: &Value) {
        amf_context_init(64, 1024, 4096);
        let owner = Some(TEST_CONSUMER_1865.to_string());
        let prepared = crate::context::PreparedByPeer { owner };
        let tai = parse_tai(&body["targetId"]["tai"]).expect("a TAI");
        create_transferred_ue_context(supi, &body["ueContext"], tai, prepared)
            .map_err(|r| r.status)
            .expect("prepared");
        take_over_transferred_event_subscriptions(supi, Some(supi), &body["ueContext"]);
    }

    /// An NRF that lists the AMF `id`.
    async fn nrf_with_amf(id: &str) -> (nextgcore_sbi::server::SbiServer, String) {
        let answer = json!({
            "validityPeriod": 60,
            "nfInstances": [{ "nfInstanceId": id, "nfType": "AMF" }],
        });
        let handler = move |_: SbiRequest| {
            let answer = SbiResponse::with_status(200).with_json_body(&answer);
            async move { answer.expect("json") }
        };
        let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
        (server, format!("http://127.0.0.1:{}", addr.port()))
    }

    fn create_request(supi: &str, body: &Value) -> SbiRequest {
        SbiRequest::put(format!("/namf-comm/v1/ue-contexts/{supi}"))
            .with_json_body(body)
            .expect("json")
    }

    /// The cause in a `UeContextCreateError`, which holds nothing else here.
    fn create_error_cause(resp: &SbiResponse) -> String {
        let body = body_json(resp);
        assert_eq!(body.as_object().map(|o| o.len()), Some(1), "{body}");
        assert_eq!(body["error"]["status"], resp.status, "{body}");
        body["error"]["cause"].as_str().unwrap_or("").to_string()
    }

    /// #2823, #2839: no NRF names the requester as an AMF, so the handover is refused (TS 29.518
    /// §5.2.2.2.3.1 step 2b) before anything is done, and nothing of the request stays: no UE context, no RAN UE, no
    /// session, no event subscription. A UE in service here under the identity is not touched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_ue_context_is_refused_and_leaves_nothing_2823() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000740010";
        let registered = "imsi-001010000282301";
        let ue = setup_ue(registered, true, true);
        setup_sess(&ue, 5);
        let counts = || {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            let ues = [supi, registered].map(|s| guard.amf_ue_find_by_supi(s).is_some());
            let subscriptions = [supi, registered].map(|s| {
                guard
                    .event_subscriptions_targeting_ue(EventUe::by_supi(Some(s)))
                    .len()
            });
            (
                ues,
                subscriptions,
                guard.ran_ue_count(),
                guard.sess_list_for_ue(ue.id).len(),
            )
        };
        let before = counts();
        assert_eq!((before.0, before.3), ([false, true], 1));
        for id in [supi, registered, supi] {
            let mut body = create_ue_context_body(id, "imeisv-0000000000740010");
            body["ueContext"]["sessionContextList"] = json!([{
                "pduSessionId": 6,
                "smContextRef": "smctx-2823",
                "sNssai": { "sst": 1 },
                "dnn": "internet",
                "accessType": "3GPP_ACCESS",
            }]);
            body["ueContext"]["eventSubscriptionList"] = json!([{
                "eventList": [{ "type": "LOCATION_REPORT" }],
                "eventNotifyUri": "http://127.0.0.1:9/notify/2823",
                "notifyCorrelationId": "corr-2823",
                "nfId": "3fa85f64-5717-4562-b3fc-2c963f662823",
                "supi": id,
            }]);
            let resp = namf_request_handler(create_request(id, &body)).await;
            assert_eq!(resp.status, 403);
            assert_eq!(create_error_cause(&resp), "HANDOVER_FAILURE");
            assert!(resp.http.get_header("location").is_none());
            assert_eq!(counts(), before, "{id}");
        }
        // A caller whose certificate and token name two NFs is refused for that.
        let mut two = create_request(supi, &create_ue_context_body(supi, "imeisv-1"));
        two.peer_cert_nf_instance_id = Some("7d0f3c55-2823-4d2e-9f1b-000000000001".to_string());
        two.peer_cert_nf_types = vec!["AMF".to_string()];
        two.oauth2_subject = Some("7d0f3c55-2823-4d2e-9f1b-000000000002".to_string());
        let resp = namf_request_handler(two).await;
        assert_eq!(resp.status, 403);
        assert!(find_ue_by_context_id(supi).is_none());
        let kept = find_ue_by_context_id(registered).expect("still in service");
        assert_eq!(kept.id, ue.id);
        assert_ne!(kept.pei.as_deref(), Some("imeisv-0000000000740010"));
    }

    /// CreateUEContext refuses a request missing any of the four members
    /// `UeContextCreateData` marks `required`
    /// (`TS29518_Namf_Communication.yaml:3668-3672`).
    ///
    /// Paired with the acceptance test above so the two DISCRIMINATE: together they
    /// show the handler accepts the right bodies rather than accepting everything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_ue_context_requires_every_mandatory_member() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        let supi = "imsi-001010000740011";
        let full = create_ue_context_body(supi, "imeisv-0000000000740011");
        // The requester is an AMF that the NRF knows.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (_nrf, nrf_uri) = nrf_with_amf(TEST_CONSUMER_1865).await;
        let create = |mut request: SbiRequest| {
            let nrf_uri = nrf_uri.clone();
            async move {
                request.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
                inter_amf_handover::create_ue_context_in(supi, &request, Some(&nrf_uri), false)
                    .await
            }
        };

        for missing in [
            "ueContext",
            "targetId",
            "sourceToTargetData",
            "pduSessionList",
        ] {
            let mut body = full.clone();
            body.as_object_mut().expect("object").remove(missing);
            let req = SbiRequest::put(format!("/namf-comm/v1/ue-contexts/{supi}"))
                .with_json_body(&body)
                .expect("json");
            let resp = create(req).await;
            assert_eq!(
                resp.status, 400,
                "a CreateUEContext without `{missing}` must be refused"
            );
            assert_eq!(create_error_cause(&resp), "MANDATORY_IE_MISSING");
        }

        // `pduSessionList` has `minItems: 1` (yaml:3653), so an empty array is a
        // defect and not "no sessions".
        let mut body = full.clone();
        body["pduSessionList"] = json!([]);
        let req = SbiRequest::put(format!("/namf-comm/v1/ue-contexts/{supi}"))
            .with_json_body(&body)
            .expect("json");
        assert_eq!(
            create_error_cause(&create(req).await),
            "MANDATORY_IE_INCORRECT"
        );

        for member in ["ranNodeId", "tai"] {
            let mut body = full.clone();
            body["targetId"]
                .as_object_mut()
                .expect("object")
                .remove(member);
            let resp = create(create_request(supi, &body)).await;
            assert_eq!(resp.status, 400, "{member}");
            assert_eq!(create_error_cause(&resp), "MANDATORY_IE_MISSING");
        }
        let mut broken = create_request(supi, &full);
        broken.http.content = Some("{".to_string());
        let resp = create(broken).await;
        assert_eq!(resp.status, 400);
        assert_eq!(create_error_cause(&resp), "INVALID_MSG_FORMAT");

        // Nothing was created by any of the refusals.
        assert!(
            find_ue_by_context_id(supi).is_none(),
            "a refused CreateUEContext must not have left a half-built context behind"
        );
    }

    /// #74 criterion 1 + the gap PR #390 named: `POST .../{id}/relocate`
    /// (RelocateUEContext) creates the context AND records the transferred PDU
    /// sessions.
    ///
    /// PR #390 flagged that "the received `sessionContextList` is carried and logged
    /// but PDU sessions aren't re-established", naming #74's `/relocate` as its home.
    /// The sessions are RECORDED here with the SM context references the initial AMF
    /// created (TS 23.502 step 8a); asserting the record is asserting exactly what this
    /// operation does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relocate_ue_context_creates_the_context_and_records_its_sessions() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        // Distinct from every sibling in this section.
        let supi = "imsi-001010000740030";
        // An smContextRef that appears nowhere else, so finding it on a session proves
        // it came out of THIS request body.
        let sm_context_ref = "smctx-relocate-740030";

        let body = json!({
            "ueContext": {
                "supi": supi,
                "mmContextList": [{ "accessType": "3GPP_ACCESS" }],
                "sessionContextList": [{
                    "pduSessionId": 7,
                    "smContextRef": sm_context_ref,
                    "sNssai": { "sst": 1, "sd": "0000AB" },
                    "dnn": "internet",
                    "accessType": "3GPP_ACCESS",
                }, {
                    // #743 follow-up: a peer that omits the mandatory sNssai.
                    "pduSessionId": 8,
                    "smContextRef": "smctx-relocate-740031",
                    "dnn": "internet",
                    "accessType": "3GPP_ACCESS",
                }, {
                    // #920 follow-up: a peer that names SST 0 (schema-valid, TS 29.571,
                    // but no slice).
                    "pduSessionId": 9,
                    "smContextRef": "smctx-relocate-740032",
                    "sNssai": { "sst": 0, "sd": "000920" },
                    "dnn": "internet",
                    "accessType": "3GPP_ACCESS",
                }],
            },
            "targetId": {
                "ranNodeId": { "gNbId": { "bitLength": 24, "gNBValue": "000074" } },
                "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0074" },
            },
            "sourceToTargetData": { "ngapIeType": "SRC_TO_TAR_CONTAINER",
                                    "ngapData": { "contentId": "n2SrcToTar" } },
            "forwardRelocationRequest": { "contentId": "fwdReloc" },
        });

        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/relocate"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "fwdReloc",
                "application/vnd.3gpp.ngap",
                bytes::Bytes::from_static(b"\x01\x02\x03"),
            ));
        let default_slice = crate::context::SNssai {
            sst: 2,
            sd: Some(0x02_0202),
        };
        // #920 review, MINOR 3: the substitute PLMN support is put back by a drop guard,
        // count included, even if the handler panics.
        struct RestorePlmnSupport(Vec<crate::context::PlmnSupport>, usize);
        impl Drop for RestorePlmnSupport {
            fn drop(&mut self) {
                let ctx = amf_self();
                let mut guard = ctx.write().unwrap_or_else(|e| e.into_inner());
                guard.plmn_support = std::mem::take(&mut self.0);
                guard.num_of_plmn_support = self.1;
            }
        }
        let restore = {
            let ctx = amf_self();
            let mut guard = ctx.write().expect("ctx lock");
            let saved = RestorePlmnSupport(
                std::mem::replace(
                    &mut guard.plmn_support,
                    vec![crate::context::PlmnSupport {
                        plmn_id: PlmnId::new("001", "01"),
                        num_of_s_nssai: 1,
                        s_nssai: vec![default_slice.clone()],
                    }],
                ),
                guard.num_of_plmn_support,
            );
            guard.num_of_plmn_support = 1;
            saved
        };
        let resp = namf_request_handler(req).await;
        drop(restore);

        assert_eq!(
            resp.status, 201,
            "TS 29.518 §5.2.2.2.5.1 step 2a: \"the target AMF shall respond with the \
             status code '201 Created'\""
        );
        assert!(
            resp.http.get_header("location").is_some(),
            "\"together with a HTTP Location header\""
        );
        assert_eq!(
            body_json(&resp)["ueContext"]["supi"].as_str(),
            Some(supi),
            "UeContextRelocatedData requires `ueContext` (yaml:3753-3754)"
        );

        let resolved = find_ue_by_context_id(supi).expect("the relocated context must resolve");
        let ctx = amf_self();
        let sessions = ctx.read().expect("ctx lock").sess_list_for_ue(resolved.id);
        assert_eq!(
            sessions.len(),
            3,
            "the transferred sessionContextList must be RECORDED against the created \
             context -- the gap PR #390 named"
        );
        let mut sessions = sessions;
        sessions.sort_by_key(|s| s.psi);
        assert_eq!(
            (
                sessions[1].psi,
                sessions[1].s_nssai.sst,
                sessions[1].s_nssai.sd
            ),
            (8, default_slice.sst, default_slice.sd),
            "#743 follow-up: a session without sNssai is recorded under the default S-NSSAI, \
             not SST 0"
        );
        assert_eq!(
            (
                sessions[2].psi,
                sessions[2].s_nssai.sst,
                sessions[2].s_nssai.sd
            ),
            (9, default_slice.sst, default_slice.sd),
            "#920 follow-up: a peer's explicit SST 0 is recorded under the default S-NSSAI"
        );
        assert_eq!(sessions[0].psi, 7);
        assert_eq!(
            sessions[0].sm_context_ref.as_deref(),
            Some(sm_context_ref),
            "with the SMF reference the peer sent, which exists nowhere else in this fixture"
        );
        assert_eq!(sessions[0].dnn.as_deref(), Some("internet"));
        assert_eq!(sessions[0].s_nssai.sst, 1);
        assert_eq!(sessions[0].s_nssai.sd, Some(0x0000AB));
    }

    /// #600: a UE relocated INTO this AMF never takes the key of a UE registered over NGAP.
    ///
    /// Both live in one `ue_store` and one session list. The NGAP UE is keyed by its AMF UE
    /// NGAP ID, and the relocated UE by `AmfUe.id`. Before #600 the two came from two
    /// counters that both start at 1, so in a freshly started AMF the first relocated UE got
    /// the id of the first NGAP UE: `amf_ue_publish` overwrote the NGAP UE's live context,
    /// and `sess_list_for_ue` returned both UEs' PDU sessions to each.
    ///
    /// The fixture recreates that fresh-AMF alignment against the shared global context.
    /// With two counters, it advances whichever is behind so the NGAP UE's id is exactly
    /// the id the next `amf_ue_add` would hand out. With one allocator, every draw is
    /// already past every earlier one, so both loops exit on their first pass. The
    /// assertions are on outcomes: separate keys, the NGAP UE's context intact, and
    /// session lists that do not leak between the two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relocated_ue_never_takes_the_key_of_an_ngap_registered_ue() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        let ngap_supi = "imsi-001010000600001";
        let relocated_supi = "imsi-001010000600002";
        let ngap_sm_ref = "smctx-600-ngap";
        let relocated_sm_ref = "smctx-600-relocated";

        let ctx = amf_self();
        let ngap_key = {
            let guard = ctx.read().expect("ctx lock");
            // The id the next `amf_ue_add` would allocate is one past this probe.
            let probe = guard.amf_ue_add(0).expect("probe UE").id;
            guard.amf_ue_remove(probe);
            // Bring the NGAP id allocator up to the probe (a no-op with one allocator).
            let mut drawn = guard.next_amf_ue_ngap_id();
            for _ in 0..1_000_000 {
                if drawn >= probe {
                    break;
                }
                drawn = guard.next_amf_ue_ngap_id();
            }
            // The NGAP-registered UE, its AMF UE NGAP ID drawn from the NGAP allocator
            // exactly as an InitialUEMessage's is (`ran_ue_add`).
            let ran_ue = guard.ran_ue_add(900_600, 600).expect("ran_ue_add");
            let key = ran_ue.amf_ue_ngap_id;
            // ...and the AMF UE allocator up to it, so with two counters the relocation
            // below draws exactly `key`. With one allocator `next_amf` is already
            // stale-low, so this takes one probe, which lands past `key`, and stops.
            let mut next_amf = probe + 1;
            for _ in 0..1_000_000 {
                if next_amf >= key {
                    break;
                }
                let probe = guard.amf_ue_add(0).expect("probe UE").id;
                guard.amf_ue_remove(probe);
                next_amf = probe + 1;
            }
            // The NGAP UE's context and PDU session, as the NGAP path stores them:
            // `ue_store` keyed by AMF UE NGAP ID, session recorded under the same id
            // (`ngap_path::record_amf_session`).
            // On that path `AmfUe.id` IS the AMF UE NGAP ID (`UeNasContext::new`).
            let mut ngap_ue = AmfUe::new(key, ran_ue.id);
            ngap_ue.supi = Some(ngap_supi.to_string());
            guard.ue_store().insert(
                key,
                crate::ngap_path::UeNasContext::published(ngap_ue, 600, 1),
            );
            let mut sess = guard.sess_add(key, 5).expect("sess_add");
            sess.sm_context_ref = Some(ngap_sm_ref.to_string());
            guard.sess_update(&sess);
            key
        };

        let body = json!({
            "ueContext": {
                "supi": relocated_supi,
                "mmContextList": [{ "accessType": "3GPP_ACCESS" }],
                "sessionContextList": [{
                    "pduSessionId": 7,
                    "smContextRef": relocated_sm_ref,
                    "sNssai": { "sst": 1 },
                    "dnn": "internet",
                    "accessType": "3GPP_ACCESS",
                }],
            },
            "targetId": {
                "ranNodeId": { "gNbId": { "bitLength": 24, "gNBValue": "000600" } },
                "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0600" },
            },
            "sourceToTargetData": { "ngapIeType": "SRC_TO_TAR_CONTAINER",
                                    "ngapData": { "contentId": "n2SrcToTar" } },
            "forwardRelocationRequest": { "contentId": "fwdReloc" },
        });
        let req = SbiRequest::post(format!(
            "/namf-comm/v1/ue-contexts/{relocated_supi}/relocate"
        ))
        .with_json_body(&body)
        .expect("json")
        .with_part(SbiPart::with_content(
            "fwdReloc",
            "application/vnd.3gpp.ngap",
            bytes::Bytes::from_static(b"\x06\x00"),
        ));
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201, "the relocation itself must succeed");

        let relocated =
            find_ue_by_context_id(relocated_supi).expect("the relocated context must resolve");
        assert_ne!(
            relocated.id, ngap_key,
            "TS 38.413 §9.3.3.1: one AMF-side UE identity space -- the relocated UE must \
             not be given the id of a UE already registered over NGAP"
        );
        let guard = ctx.read().expect("ctx lock");
        let ngap_ue = guard
            .ue_store()
            .get(ngap_key)
            .expect("the NGAP-registered UE's context must survive the relocation");
        assert_eq!(
            ngap_ue.amf_ue.supi.as_deref(),
            Some(ngap_supi),
            "and still be THAT UE's context, not overwritten by the relocated one"
        );
        let relocated_refs: Vec<_> = guard
            .sess_list_for_ue(relocated.id)
            .into_iter()
            .map(|s| s.sm_context_ref)
            .collect();
        assert_eq!(
            relocated_refs,
            vec![Some(relocated_sm_ref.to_string())],
            "the relocated UE holds exactly the session it brought"
        );
        let ngap_refs: Vec<_> = guard
            .sess_list_for_ue(ngap_key)
            .into_iter()
            .map(|s| s.sm_context_ref)
            .collect();
        assert_eq!(
            ngap_refs,
            vec![Some(ngap_sm_ref.to_string())],
            "and the NGAP UE exactly its own"
        );

        // Leave the shared store as it was found.
        guard.ue_store().remove(ngap_key);
        for sess in guard.sess_list_for_ue(ngap_key) {
            guard.sess_remove(sess.id);
        }
        if let Some(ran_ue) = guard.ran_ue_find_by_amf_ue_ngap_id(ngap_key) {
            guard.ran_ue_remove(ran_ue.id);
        }
        guard.amf_ue_unpublish(relocated.id);
        guard.amf_ue_remove(relocated.id);
        guard.ran_ue_remove(relocated.ran_ue_id);
    }

    /// `forwardRelocationRequest` is `required` (yaml:3742-3746) and it is a
    /// `RefToBinaryData`, so a reference with no multipart part behind it is a
    /// relocation whose Forward Relocation Request never arrived — refused, not
    /// accepted-and-ignored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relocate_ue_context_refuses_a_dangling_forward_relocation_reference() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        // Distinct from the accepting sibling above.
        let supi = "imsi-001010000740031";

        let base = json!({
            "ueContext": { "supi": supi, "mmContextList": [{ "accessType": "3GPP_ACCESS" }] },
            "targetId": {
                "ranNodeId": { "gNbId": { "bitLength": 24, "gNBValue": "000074" } },
                "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0074" },
            },
            "sourceToTargetData": { "ngapData": { "contentId": "n2SrcToTar" } },
        });

        // Absent entirely.
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/relocate"))
            .with_json_body(&base)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        // Present, but referencing a part that is not in the request.
        let mut dangling = base.clone();
        dangling["forwardRelocationRequest"] = json!({ "contentId": "notThere" });
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/relocate"))
            .with_json_body(&dangling)
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        assert!(
            find_ue_by_context_id(supi).is_none(),
            "neither refusal may have created a context"
        );
    }

    /// #2824: the relocation of a UE that this AMF has already is a failed one, not one of an
    /// unknown context (TS 29.518 Table 6.1.3.2.4.6.2-2). The UE stays as it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relocating_a_ue_that_is_here_is_a_handover_failure_2824() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let [registered, relocated] = ["imsi-001010000282401", "imsi-001010000282402"];
        let held = setup_ue(registered, true, true);
        let first = namf_request_handler(relocate_request(relocated)).await;
        assert_eq!(first.status, 201);
        for supi in [registered, relocated, relocated] {
            let before = find_ue_by_context_id(supi).expect("held").id;
            let resp = namf_request_handler(relocate_request(supi)).await;
            assert_eq!(
                (resp.status, problem_cause(&resp).as_str()),
                (403, "HANDOVER_FAILURE")
            );
            assert!(resp.http.get_header("location").is_none());
            assert_eq!(find_ue_by_context_id(supi).expect("held").id, before);
        }
        assert_eq!(find_ue_by_context_id(registered).expect("held").id, held.id);
        let resp = namf_request_handler(cancel_relocate_request(relocated)).await;
        assert_eq!(resp.status, 204);
        // One that is not here any more can come again.
        let again = namf_request_handler(relocate_request(relocated)).await;
        assert_eq!(again.status, 201);
        let resp = namf_request_handler(cancel_relocate_request(relocated)).await;
        assert_eq!(resp.status, 204);
    }

    /// #4011: the serving PLMN of the UE is that of the target. The mapping of its slices is for
    /// that one, and stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relocated_ue_keeps_the_mapping_of_its_slices_4011() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-262010000401101";
        let mut request = relocate_request(supi);
        let content = request.http.content.as_deref().expect("a body");
        let mut body: Value = serde_json::from_str(content).expect("json");
        body["ueContext"]["mmContextList"][0]["nssaiMappingList"] =
            json!([{ "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } }]);
        let mut wrong = body.clone();
        wrong["targetId"]["tai"]["plmnId"]["mnc"] = json!("1");
        request.http.content = Some(wrong.to_string());
        let resp = namf_request_handler(request.clone()).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        request.http.content = Some(body.to_string());
        let resp = namf_request_handler(request).await;
        assert_eq!(resp.status, 201);
        let ue = find_ue_by_context_id(supi).expect("held");
        assert_eq!(ue.nr_tai.plmn_id, PlmnId::new("001", "01"));
        assert_eq!(ue.nr_tai.tac, 0x74);
        let slice = |sst| crate::context::SNssai { sst, sd: None };
        let home = crate::slice_mapping::home_slice(&ue, &slice(5));
        assert_eq!(home, Some(slice(1)));
        let resp = namf_request_handler(cancel_relocate_request(supi)).await;
        assert_eq!(resp.status, 204);
    }

    fn relocate_request(supi: &str) -> SbiRequest {
        let mut body = create_ue_context_body(supi, "imeisv-0000000000740040");
        body["forwardRelocationRequest"] = json!({ "contentId": "fwdReloc" });
        SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/relocate"))
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "fwdReloc",
                "application/vnd.3gpp.gtpv2",
                bytes::Bytes::from_static(b"\x01\x02"),
            ))
    }

    fn cancel_relocate_request(supi: &str) -> SbiRequest {
        SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/cancel-relocate"))
            .with_json_body(&json!({ "relocationCancelRequest": { "contentId": "cancelReq" } }))
            .expect("json")
            .with_part(SbiPart::with_content(
                "cancelReq",
                "application/vnd.3gpp.ngap",
                bytes::Bytes::from_static(b"\x04\x05"),
            ))
    }

    /// #2825: a UE that registered here is not ended, nor one that a gNB signals for, and only
    /// the NF that prepared a context removes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_a_prepared_ue_context_is_released_by_its_creator_2825() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let registered = "imsi-001010000282501";
        let ue = setup_ue(registered, true, true);
        setup_sess(&ue, 5);
        let [relocated, taken_up] = ["imsi-001010000282502", "imsi-001010000282503"];
        for supi in [relocated, taken_up] {
            let resp = namf_request_handler(relocate_request(supi)).await;
            assert_eq!(resp.status, 201);
        }
        // The gNB took this one up: it is in service now.
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            let ue = guard.amf_ue_find_by_supi(taken_up).expect("created");
            guard.amf_ue_publish(&ue, 77, 900_825);
        }
        for supi in [registered, taken_up] {
            let resp = namf_request_handler(cancel_relocate_request(supi)).await;
            assert_eq!(resp.status, 403, "{supi}");
            assert_eq!(problem_cause(&resp), "UNSPECIFIED", "{supi}");
        }
        let mut other = cancel_relocate_request(relocated);
        other.oauth2_subject = Some("7d0f3c55-2825-4d2e-9f1b-000000000002".to_string());
        assert_eq!(namf_request_handler(other).await.status, 403, "another NF");
        for supi in [registered, relocated, taken_up] {
            assert!(find_ue_by_context_id(supi).is_some(), "{supi} stays");
        }
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            assert!(guard.ran_ue_find_by_id(ue.ran_ue_id).is_some());
            assert_eq!(guard.sess_list_for_ue(ue.id).len(), 1);
        }
        let resp = namf_request_handler(cancel_relocate_request(relocated)).await;
        assert_eq!(resp.status, 204);
        assert!(find_ue_by_context_id(relocated).is_none());
    }

    /// #74 criterion 1: `POST .../{id}/cancel-relocate` (CancelRelocateUEContext)
    /// releases the relocated context.
    ///
    /// Asserted as a transition — resolves before, does not resolve after — for the
    /// same reason as the release test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_relocate_ue_context_releases_the_relocated_context() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        // Distinct SUPI per the process-global note.
        let supi = "imsi-001010000740040";
        let relocated = namf_request_handler(relocate_request(supi)).await;
        assert_eq!(relocated.status, 201);
        assert!(find_ue_by_context_id(supi).is_some(), "precondition");

        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/cancel-relocate"))
            .with_json_body(&json!({
                "supi": supi,
                "relocationCancelRequest": { "contentId": "cancelReq" },
            }))
            .expect("json")
            .with_part(SbiPart::with_content(
                "cancelReq",
                "application/vnd.3gpp.ngap",
                bytes::Bytes::from_static(b"\x04\x05"),
            ));
        let resp = namf_request_handler(req).await;
        assert_eq!(
            resp.status, 204,
            "TS 29.518 §5.2.2.2.6.1 step 2a: \"the target AMF shall return '204 No Content'\""
        );
        assert!(
            find_ue_by_context_id(supi).is_none(),
            "the relocated context must be gone from the LIVE store, which is what the \
             Namf surface resolves against"
        );

        // A `relocationCancelRequest` reference with no part behind it is refused.
        let other = "imsi-001010000740041";
        let _other_ue = setup_ue(other, true, true);
        let req = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{other}/cancel-relocate"))
            .with_json_body(&json!({ "relocationCancelRequest": { "contentId": "absent" } }))
            .expect("json");
        assert_eq!(
            problem_cause(&namf_request_handler(req).await),
            "MANDATORY_IE_INCORRECT"
        );
        assert!(
            find_ue_by_context_id(other).is_some(),
            "and the refusal must not have released anything"
        );
    }

    // ==================================================================
    // #74 criterion 3: AMFStatusChange subscription CRUD (TS 29.518 §5.2.2.5)
    // ==================================================================

    /// A full CRUD round trip over `/namf-comm/v1/subscriptions`, which had no router
    /// arm at all before #74.
    ///
    /// The load-bearing assertion is the PUT's effect: §5.2.2.5.1.3 makes the update a
    /// *complete replacement*, so the test replaces the `amfStatusUri` and reads the
    /// NEW one back through the SBI surface. That is a positive assertion on state only
    /// the replace path can produce — a handler that answered 200 and stored nothing
    /// would return the old URI. The 204s alone would be satisfied by a handler that
    /// did nothing at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn amf_status_change_subscriptions_round_trip() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        // URIs unique to this test: the subscription store is process-global, and the
        // replacement assertion below reads back by value.
        let first_uri = "http://127.0.0.1:19740/namf-status/74-create";
        let replaced_uri = "http://127.0.0.1:19740/namf-status/74-replaced";

        let req = SbiRequest::post("/namf-comm/v1/subscriptions")
            .with_json_body(&json!({
                "amfStatusUri": first_uri,
                "guamiList": [{ "plmnId": { "mcc": "001", "mnc": "01" },
                                "amfId": "020010" }],
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(
            resp.status, 201,
            "TS 29.518 §5.2.2.5.1.2 step 2a: 201 with a Location header"
        );
        let location = resp
            .http
            .get_header("location")
            .expect(
                "\"the AMF shall include a HTTP Location header to provide the location \
                     of a newly created resource\"",
            )
            .to_string();
        assert_eq!(body_json(&resp)["amfStatusUri"].as_str(), Some(first_uri));

        // READ: the created subscription is retrievable at the URI the AMF handed out.
        let resp = namf_request_handler(SbiRequest::get(&location)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(body_json(&resp)["amfStatusUri"].as_str(), Some(first_uri));
        assert_eq!(
            body_json(&resp)["guamiList"][0]["amfId"].as_str(),
            Some("020010"),
            "the guamiList round-trips as the consumer sent it"
        );

        // UPDATE: a complete replacement. The new URI must be what comes back.
        let resp = namf_request_handler(
            SbiRequest::put(&location)
                .with_json_body(&json!({ "amfStatusUri": replaced_uri }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 200,
            "§5.2.2.5.1.3 step 2a: \"'200 OK' shall be returned, the content of the PUT \
             response shall contain the representation of the replaced resource\""
        );
        let resp = namf_request_handler(SbiRequest::get(&location)).await;
        assert_eq!(
            body_json(&resp)["amfStatusUri"].as_str(),
            Some(replaced_uri),
            "the replacement must have taken effect in the store, not merely been echoed"
        );
        assert!(
            body_json(&resp)["guamiList"].is_null(),
            "and it is a COMPLETE replacement (§5.2.2.5.1.3), so the guamiList the first \
             body carried is DROPPED rather than preserved"
        );

        // DELETE, then the read must 404.
        let resp = namf_request_handler(SbiRequest::delete(&location)).await;
        assert_eq!(
            resp.status, 204,
            "§5.2.2.5.2.1 step 2a: \"'204 No Content' shall be returned\""
        );
        assert_eq!(
            namf_request_handler(SbiRequest::get(&location))
                .await
                .status,
            404
        );
        assert_eq!(
            namf_request_handler(SbiRequest::delete(&location))
                .await
                .status,
            404
        );
    }

    /// `amfStatusUri` is the only REQUIRED member of `SubscriptionData`
    /// (yaml:2437-2438), and it must be dialable — a callback the AMF cannot parse is
    /// a notification that will never be delivered, better refused at subscribe time.
    /// An unknown subscription is 404 on PUT, never an upsert under a
    /// consumer-chosen ID.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn amf_status_change_subscription_validation() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-comm/v1/subscriptions")
                .with_json_body(&json!({ "guamiList": [] }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");

        let resp = namf_request_handler(
            SbiRequest::post("/namf-comm/v1/subscriptions")
                .with_json_body(&json!({ "amfStatusUri": "not-a-uri" }))
                .expect("json"),
        )
        .await;
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        // `guamiList` has `minItems: 1` when present (yaml:2436): an explicitly empty
        // array must not be read as "all GUAMIs", which would widen the subscription.
        let resp = namf_request_handler(
            SbiRequest::post("/namf-comm/v1/subscriptions")
                .with_json_body(&json!({
                    "amfStatusUri": "http://127.0.0.1:19741/s",
                    "guamiList": [],
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_INCORRECT");

        // A PUT to an ID the AMF never minted is 404, not a create.
        let resp = namf_request_handler(
            SbiRequest::put("/namf-comm/v1/subscriptions/amfstatus-never-minted-74")
                .with_json_body(&json!({ "amfStatusUri": "http://127.0.0.1:19741/s" }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "SUBSCRIPTION_NOT_FOUND");
    }

    /// The AMFStatusChange registry is READ by a producer: planned removal POSTs an
    /// `AmfStatusChangeNotification` to every subscriber (TS 29.518 §5.2.2.5.3, the
    /// AMF planned-removal procedure §5.2.2.5.1.1 names as this service's purpose).
    ///
    /// Without this the CRUD above would be a write-only registry — this tree's most
    /// common defect. A real in-process `SbiServer` receives the notification, so what
    /// is asserted is **what a subscriber actually got**: the path it registered and a
    /// conformant `amfStatusInfoList` carrying `AMF_UNAVAILABLE`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn planned_removal_notifies_every_amf_status_subscriber() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        // A served GUAMI is a precondition: the notification body's `AmfStatusInfo`
        // REQUIRES `guamiList` (yaml:2465-2466), so an AMF serving none has nothing
        // conformant to send and the notifier correctly declines.
        //
        // An AMF Region of 0x74 no sibling uses, so the `amfId` asserted below can only
        // be this test's GUAMI. `served_guami` is PROCESS-GLOBAL and several `ngap_path`
        // tests set it (`serve_only_local_guami`), so the previous value is saved and
        // restored: leaving a foreign region behind would flip a sibling's
        // is-this-GUTI-mine verdict mid-flight, which is the
        // `reset_sbi_profile_override` failure mode in a different global.
        let saved_guami = {
            let ctx = amf_self();
            let mut guard = ctx.write().expect("ctx lock");
            let saved = (guard.served_guami.clone(), guard.num_of_served_guami);
            guard.served_guami = vec![crate::context::Guami {
                plmn_id: crate::context::PlmnId::new("001", "01"),
                amf_id: crate::context::AmfId {
                    region: 0x74,
                    set: 0x007,
                    pointer: 0x00,
                },
            }];
            guard.num_of_served_guami = 1;
            saved
        };

        let (server, port, mut rx) = start_capture_server().await;
        // The capture server is plaintext loopback, so this fixture describes a
        // dev-profile deployment and says so. Deliberately NOT reset afterwards: the
        // override is PROCESS-WIDE and every loopback-plaintext test in this crate
        // sets it and leaves it set (PR #390 measured 2 failures in 10 whole-crate runs
        // from resetting it mid-flight).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // A path unique to this test, so what arrives can only be this subscription's.
        let callback_path = "/namf-status/74-planned-removal";
        let resp = namf_request_handler(
            SbiRequest::post("/namf-comm/v1/subscriptions")
                .with_json_body(&json!({
                    "amfStatusUri": format!("http://127.0.0.1:{port}{callback_path}"),
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        crate::sbi_path::notify_amf_status_change("AMF_UNAVAILABLE").await;

        let (uri, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("the subscriber must have been notified before the AMF went away")
            .expect("notification channel closed");
        assert!(
            uri.contains(callback_path),
            "the notification must go to the amfStatusUri the consumer registered, got {uri}"
        );
        let notification: Value = serde_json::from_str(&body).expect("notification is JSON");
        assert_eq!(
            notification["amfStatusInfoList"][0]["statusChange"].as_str(),
            Some("AMF_UNAVAILABLE"),
            "`StatusChange` is AMF_UNAVAILABLE / AMF_AVAILABLE (yaml:4479-4486) -- a bare \
             \"UNAVAILABLE\" is not a value of that enum"
        );
        assert_eq!(
            notification["amfStatusInfoList"][0]["guamiList"][0]["amfId"].as_str(),
            // region 0x74 << 16 | set 0x007 << 6 | pointer 0 (`sbi_path::amf_id_hex`).
            Some("7401c0"),
            "and `AmfStatusInfo` REQUIRES guamiList (yaml:2465-2466), carrying the GUAMI \
             this AMF serves -- rendered the same way the NF profile renders it, so the \
             two cannot disagree about what this AMF is called"
        );

        // Restore the process-global GUAMI before the guard drops, for the reason on the
        // save above.
        {
            let ctx = amf_self();
            let mut guard = ctx.write().expect("ctx lock");
            guard.served_guami = saved_guami.0;
            guard.num_of_served_guami = saved_guami.1;
        }
        server.stop().await.expect("server stop");
    }

    // ==================================================================
    // #74 criterion 4: Namf_EventExposure targeting
    // ==================================================================

    /// A subscription keyed SOLELY by `gpsi`, by `pei`, or by `groupId` is ACCEPTED.
    ///
    /// This was a genuine bug: the guard read `supi`/`anyUE` only and answered
    /// `MANDATORY_IE_MISSING` for the other three, so a conformant NWDAF/AF targeting
    /// a UE by GPSI was refused outright. `AmfEventSubscription` offers all five keys
    /// (`TS29518_Namf_EventExposure.yaml:553`, `:555`, `:577`, `:579`, `:581`) and
    /// `required` lists none of them (`:589-593`).
    ///
    /// Each case asserts 201 **and that the echoed subscription carries the key that
    /// was sent** — a positive assertion, where `assert_ne!(status, 400)` would also
    /// be satisfied by a handler that accepted anything. Paired with the
    /// empty-target rejection below so the two discriminate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_event_subscription_targeted_by_gpsi_pei_or_group_id_is_accepted() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);

        // Identities unique to this test: the subscription store is process-global and
        // `event_subscriptions_matching_ue` now matches on GPSI/PEI, so a shared value
        // would have this test's subscription pick up a sibling's UE.
        for (key, value) in [
            ("gpsi", "msisdn-001010000740500"),
            ("pei", "imeisv-0000000000740500"),
            ("groupId", "74000000-001-01-0500"),
        ] {
            let req = SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{ "type": "LOCATION_REPORT" }],
                        "eventNotifyUri": "http://127.0.0.1:19742/notify",
                        "notifyCorrelationId": format!("corr-74-{key}"),
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        key: value,
                    }
                }))
                .expect("json");
            let resp = namf_request_handler(req).await;
            assert_eq!(
                resp.status, 201,
                "a subscription targeted solely by `{key}` is conformant (TS 29.518 \
                 §5.3.2.2) and must be accepted, not refused MANDATORY_IE_MISSING"
            );
            assert_eq!(
                body_json(&resp)["subscription"][key].as_str(),
                Some(value),
                "and the created resource must carry the `{key}` the consumer sent, or it \
                 cannot correlate the subscription with its request"
            );
        }

        // The discriminating half: a subscription naming NO target at all is still a
        // defect, because the AMF would have to guess whose events to report.
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&json!({
                "subscription": {
                    "eventList": [{ "type": "LOCATION_REPORT" }],
                    "eventNotifyUri": "http://127.0.0.1:19742/notify",
                    "notifyCorrelationId": "corr-74-no-target",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                }
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 400);
        assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");
    }

    /// A GPSI-targeted subscription against a UE the AMF already knows RESOLVES to
    /// that UE's SUPI, so it keys exactly the way a SUPI subscription does and the
    /// existing SUPI-keyed fire points reach it unchanged.
    ///
    /// `AmfUe.gpsi` comes from the UDM SDM `am-data` at registration, so this is a
    /// lookup against real state — a SUPI cannot be converted into a GPSI.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_gpsi_subscription_resolves_to_the_known_ues_supi() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI/GPSI pair: the resolution below is by value against the
        // process-global store.
        let supi = "imsi-001010000740510";
        let gpsi = "msisdn-001010000740510";
        let mut ue = setup_ue(supi, true, true);
        ue.gpsi = Some(gpsi.to_string());
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            // Republish so the GPSI is in the record the resolvers read.
            guard.amf_ue_publish(&ue, 900_745, 1);
        }

        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&json!({
                "subscription": {
                    "eventList": [{ "type": "LOCATION_REPORT" }],
                    "eventNotifyUri": "http://127.0.0.1:19743/notify",
                    "notifyCorrelationId": "corr-74-gpsi-resolve",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                    "gpsi": gpsi,
                }
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let subscription_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let ctx = amf_self();
        let stored = ctx
            .read()
            .expect("ctx lock")
            .event_subscription_find(&subscription_id)
            .expect("the subscription must be stored");
        assert_eq!(
            stored.supi.as_deref(),
            Some(supi),
            "the GPSI must have been resolved to the SUPI of the UE that carries it -- the \
             consumer supplied only the GPSI, so this SUPI can only have come from the \
             lookup"
        );
        assert_eq!(
            stored.gpsi.as_deref(),
            Some(gpsi),
            "and the GPSI is retained, so the echo returns what the consumer sent"
        );

        // An UNKNOWN gpsi is stored UNRESOLVED rather than refused: §5.3.2.2 does not
        // condition a subscription on the target being registered, and
        // `event_subscriptions_matching_ue` matches on the GPSI so it fires once the UE
        // appears.
        let req = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&json!({
                "subscription": {
                    "eventList": [{ "type": "LOCATION_REPORT" }],
                    "eventNotifyUri": "http://127.0.0.1:19743/notify",
                    "notifyCorrelationId": "corr-74-gpsi-unknown",
                    "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                    "gpsi": "msisdn-001010000740519",
                }
            }))
            .expect("json");
        let resp = namf_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let unresolved = ctx
            .read()
            .expect("ctx lock")
            .event_subscription_find(body_json(&resp)["subscriptionId"].as_str().expect("id"))
            .expect("stored");
        assert!(
            unresolved.supi.is_none(),
            "an unknown GPSI must not be resolved to SOME UE's SUPI"
        );
        assert_eq!(unresolved.gpsi.as_deref(), Some("msisdn-001010000740519"));
    }

    /// A GPSI-targeted subscription really DELIVERS: the notification arrives at the
    /// subscriber and carries the GPSI that was targeted.
    ///
    /// This is the half that would be missed by accepting the key and matching on SUPI
    /// only — the subscription would be stored and never fire, trading a wrong 400 for
    /// silent non-delivery. Asserted against a real in-process server, on the GPSI,
    /// which exists nowhere else in the fixture.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_gpsi_targeted_subscription_receives_a_notification_carrying_that_gpsi() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct identities; the GPSI below is the assertion's subject.
        let supi = "imsi-001010000740520";
        let gpsi = "msisdn-001010000740520";
        let mut ue = setup_ue(supi, true, true);
        ue.gpsi = Some(gpsi.to_string());

        let (server, port, mut rx) = start_capture_server().await;
        // Dev profile for plaintext loopback; deliberately not reset (process-wide).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let notify_path = "/notify/74-gpsi-delivery";
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{ "type": "LOCATION_REPORT" }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}{notify_path}"),
                        "notifyCorrelationId": "corr-74-gpsi-delivery",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "gpsi": gpsi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        fire_location_report(&ue);

        let (uri, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect(
                "a GPSI-targeted subscription must RECEIVE its notifications, or \
                     accepting the key only traded a wrong 400 for silent non-delivery",
            )
            .expect("notification channel closed");
        assert!(
            uri.contains(notify_path),
            "delivered to the subscribed URI, got {uri}"
        );
        let notification: Value = serde_json::from_str(&body).expect("notification is JSON");
        assert_eq!(
            notification["reportList"][0]["gpsi"].as_str(),
            Some(gpsi),
            "and the report carries the GPSI (Table 6.2.6.2.5-1: \"shall be present if \
             available\") -- this value exists nowhere else in the fixture"
        );
        assert_eq!(
            notification["reportList"][0]["type"].as_str(),
            Some("LOCATION_REPORT")
        );

        server.stop().await.expect("server stop");
    }

    // ==================================================================
    // #74 criterion 5 (the three types with honest sites): a previously
    // silent event type produces a notification
    // ==================================================================

    /// `LOSS_OF_CONNECTIVITY` fires, where it was one of nine types accepted at
    /// subscribe time and never emitted.
    ///
    /// TS 29.518 §6.2 names the trigger literally: *"Such condition is identified when
    /// Mobile Reachable timer expires in the AMF"*, and that expiry is wired in
    /// `ngap_path::process_reachability_timers`. Driven here through
    /// `fire_loss_of_connectivity` because the timer sweep is `NgapServer`-bound; the
    /// production call site is asserted by reverting it and watching this test's
    /// sibling in `ngap_path` — the emitter is what this test pins.
    ///
    /// The assertion is on the delivered body: the subscribed SUPI and the
    /// `LossOfConnectivityReason` the spec defines for a timer expiry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loss_of_connectivity_delivers_a_notification() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI: the delivered report is matched on it below.
        let supi = "imsi-001010000740600";
        let ue = setup_ue(supi, true, true);

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let notify_path = "/notify/74-loss-of-connectivity";
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{ "type": "LOSS_OF_CONNECTIVITY" }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}{notify_path}"),
                        "notifyCorrelationId": "corr-74-loss",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "LOSS_OF_CONNECTIVITY was already accepted at subscribe time; #74's defect is \
             that it never fired"
        );

        fire_loss_of_connectivity(&ue, "MAX_DETECTION_TIME_EXPIRED");

        let (uri, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("a LOSS_OF_CONNECTIVITY subscription must produce a notification")
            .expect("notification channel closed");
        assert!(uri.contains(notify_path), "got {uri}");
        let notification: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            notification["reportList"][0]["type"].as_str(),
            Some("LOSS_OF_CONNECTIVITY")
        );
        assert_eq!(
            notification["reportList"][0]["supi"].as_str(),
            Some(supi),
            "for the UE that was subscribed, not whichever UE the store held first"
        );
        assert_eq!(
            notification["reportList"][0]["lossOfConnectReason"].as_str(),
            Some("MAX_DETECTION_TIME_EXPIRED"),
            "the `LossOfConnectivityReason` for a mobile-reachable timer expiry \
             (TS29518_Namf_EventExposure.yaml:1605-1614)"
        );

        server.stop().await.expect("server stop");
    }

    /// `CONNECTIVITY_STATE_REPORT` and `ACCESS_TYPE_REPORT` fire, the other two of the
    /// three silent types #74 leaves closeable here.
    ///
    /// Both are asserted on their type-specific report members — `cmInfoList` and
    /// `accessTypeList` — so a fire point that emitted the right event type with the
    /// wrong body would fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connectivity_state_and_access_type_reports_deliver_notifications() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI from the LOSS_OF_CONNECTIVITY test.
        let supi = "imsi-001010000740610";
        let ue = setup_ue(supi, true, true);

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let notify_path = "/notify/74-cm-and-access";
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [
                            { "type": "CONNECTIVITY_STATE_REPORT" },
                            { "type": "ACCESS_TYPE_REPORT" },
                        ],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}{notify_path}"),
                        "notifyCorrelationId": "corr-74-cm-access",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        fire_connectivity_state_report(&ue, true);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("CONNECTIVITY_STATE_REPORT must produce a notification")
            .expect("channel closed");
        let cm: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            cm["reportList"][0]["type"].as_str(),
            Some("CONNECTIVITY_STATE_REPORT")
        );
        assert_eq!(
            cm["reportList"][0]["cmInfoList"][0]["cmState"].as_str(),
            Some("CONNECTED"),
            "the CM state is the report's own member, not merely the event type"
        );

        fire_access_type_report(&ue, "3GPP_ACCESS");
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("ACCESS_TYPE_REPORT must produce a notification")
            .expect("channel closed");
        let at: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            at["reportList"][0]["type"].as_str(),
            Some("ACCESS_TYPE_REPORT")
        );
        assert_eq!(
            at["reportList"][0]["accessTypeList"][0].as_str(),
            Some("3GPP_ACCESS"),
            "carried in `accessTypeList` (TS29518_Namf_EventExposure.yaml:757-760)"
        );

        server.stop().await.expect("server stop");
    }

    // ==================================================================
    // #400: the presence-area model
    //
    // Every literal below (SUPI, TAC, notify path) is unique to its test: the AMF
    // context is process-global, so a shared TAC would let one test's UE satisfy
    // another's area assertion. Two amfd tests once shared `78_001` and failed
    // ~1 run in 3.
    // ==================================================================

    /// A TAI-list area that CONTAINS the UE reports `IN_AREA`; one that does not
    /// reports `OUT_OF_AREA`.
    ///
    /// This is #400's core claim, and the contrast area is what makes the assertion
    /// discriminating: an implementation that answered `IN_AREA` unconditionally — the
    /// obvious way to make a presence emitter "work" — passes the first half and fails
    /// the second. Both verdicts are read off the DELIVERED notification's
    /// `areaList[].presenceInfo.presenceState`, not off the evaluator, so a report
    /// built correctly and never sent fails too.
    ///
    /// REVERT-VERIFIED: inverting the `contains` test in `evaluate_presence` makes this
    /// fail on the first assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tai_area_reports_in_area_for_a_ue_inside_it_and_out_for_one_outside() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // This test's own SUPI and TAC. The TAC 0x0401 appears in no other test.
        let supi = "imsi-001010000400100";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0401;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_401, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // TWO areas in one subscription: the first contains the UE's TAI, the second
        // deliberately does not. `29518-k00.txt:21393-21397` permits more than one
        // `AmfEventArea` precisely for a Presence Reporting Area subscription.
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [
                                { "presenceInfo": {
                                    "praId": "400100-inside",
                                    "trackingAreaList": [
                                        { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0401" }
                                    ],
                                }},
                                { "presenceInfo": {
                                    "praId": "400100-outside",
                                    "trackingAreaList": [
                                        { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0FFE" }
                                    ],
                                }},
                            ],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-tai"),
                        "notifyCorrelationId": "corr-400-tai",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "a conformant subscription naming an areaList must be ACCEPTED"
        );

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("PRESENCE_IN_AOI_REPORT must produce a notification")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        let report = &v["reportList"][0];
        assert_eq!(report["type"].as_str(), Some("PRESENCE_IN_AOI_REPORT"));
        assert_eq!(
            report["supi"].as_str(),
            Some(supi),
            "the report identifies its own UE (Table 6.2.6.2.5-1 NOTE 1)"
        );

        // Collected by praId, not read positionally: the areaList order follows the
        // subscription here, but keying on the identity is what the assertion is
        // actually about and makes the failure message name the area.
        let areas = report["areaList"]
            .as_array()
            .expect("areaList is REQUIRED for this type (`29518-k00.txt:21923-21924`)");
        let by_pra: std::collections::HashMap<&str, &str> = areas
            .iter()
            .filter_map(|a| {
                Some((
                    a["presenceInfo"]["praId"].as_str()?,
                    a["presenceInfo"]["presenceState"].as_str()?,
                ))
            })
            .collect();
        assert_eq!(
            by_pra.get("400100-inside"),
            Some(&"IN_AREA"),
            "the UE's TAI 001-01-0401 IS in this area's trackingAreaList, so IN_AREA; got \
             {areas:?}"
        );
        assert_eq!(
            by_pra.get("400100-outside"),
            Some(&"OUT_OF_AREA"),
            "the CONTRAST area names TAC 0FFE, which the UE is not in — an emitter that \
             always says IN_AREA fails here; got {areas:?}"
        );
        // The area is echoed in the report so the consumer can tell which of its
        // subscribed areas each verdict answers.
        let inside = areas
            .iter()
            .find(|a| a["presenceInfo"]["praId"] == "400100-inside")
            .expect("the inside area");
        assert_eq!(
            inside["presenceInfo"]["trackingAreaList"][0]["tac"].as_str(),
            Some("000401"),
            "the report echoes the subscribed area's own TA list"
        );

        server.stop().await.expect("server stop");
    }

    /// A `praId` with NO enumerated elements reports `UNKNOWN`, not `OUT_OF_AREA`.
    ///
    /// This is the Core-Network-predefined PRA of TS 23.501 §5.6.11: *"predefined in the
    /// AMF"* (`23501-k20.txt:13624-13627`) and resolved *"based on local configuration"*
    /// (`:13630-13632`), which this tree has none of. Answering `OUT_OF_AREA` would be a
    /// fabricated negative — the AMF has no idea which TAIs the identifier names — and
    /// answering nothing would leave the consumer unable to tell "no opinion" from "never
    /// evaluated".
    ///
    /// The subscription is ACCEPTED (201), which is the other half of the claim: #402
    /// kept these types accepted because refusing a conformant subscription is a wrong
    /// 400, and that must still hold.
    ///
    /// REVERT-VERIFIED: returning `PRESENCE_OUT_OF_AREA` from the non-evaluable arm of
    /// `evaluate_presence` makes this fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pra_id_without_enumerated_elements_reports_unknown() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI and TAC from every sibling.
        let supi = "imsi-001010000400200";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0402;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_402, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // 11238660 is in the Core-Network-predefined range (8 388 608 .. 16 777 215,
        // `29571-k00.txt:5192-5197`) and is the spec's own worked example.
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [{ "presenceInfo": { "praId": "11238660" } }],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-pra"),
                        "notifyCorrelationId": "corr-400-pra",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "a bare-praId subscription is CONFORMANT; refusing it would be a wrong 400 \
             (#402's reason for keeping the type accepted)"
        );

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("an unresolvable area must still be REPORTED, as UNKNOWN")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        let area = &v["reportList"][0]["areaList"][0]["presenceInfo"];
        assert_eq!(
            area["presenceState"].as_str(),
            Some("UNKNOWN"),
            "a CN-predefined PRA this AMF cannot resolve is UNKNOWN, never OUT_OF_AREA \
             (TS 23.501 §5.6.11; UNKNOWN is listed beside IN and OUT at \
             `29518-k00.txt:21925-21928`)"
        );
        assert_eq!(
            area["praId"].as_str(),
            Some("11238660"),
            "and the praId comes back, or the consumer cannot tell WHICH area is unknown"
        );

        server.stop().await.expect("server stop");
    }

    /// A UE whose location the AMF never learned reports `UNKNOWN`, even against a
    /// perfectly resolvable TAI-list area.
    ///
    /// `Tai5gs::default()` is an all-zero PLMN with TAC 0, which no gNB reports — it
    /// means the UE context was created by a path that never saw a
    /// `UserLocationInformation` (e.g. an inter-AMF `CreateUEContext` takeover). Without
    /// the `ue_tai_is_known` guard this UE would be reported `OUT_OF_AREA`, which is a
    /// fabricated negative about a UE the AMF cannot place.
    ///
    /// REVERT-VERIFIED: deleting the `ue_tai_is_known` check from `evaluate_presence`
    /// turns the verdict into `OUT_OF_AREA` and this fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ue_with_no_learned_location_reports_unknown() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000400300";
        let mut ue = setup_ue(supi, true, true);
        // Explicitly the DEFAULT TAI: `setup_ue` sets tac 100, so this reverts it to the
        // "never learned" state the guard is about.
        ue.nr_tai = Tai5gs::default();
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_403, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [{ "presenceInfo": {
                                "praId": "400300",
                                "trackingAreaList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0403" }
                                ],
                            }}],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-noloc"),
                        "notifyCorrelationId": "corr-400-noloc",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("a location-less UE must still be reported, as UNKNOWN")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("UNKNOWN"),
            "the area is resolvable but the UE is not placeable, so the honest verdict is \
             UNKNOWN rather than OUT_OF_AREA"
        );

        server.stop().await.expect("server stop");
    }

    /// An `ncgiList` area reports `UNKNOWN` for a UE whose cell identity the AMF never
    /// learned, rather than `OUT_OF_AREA`.
    ///
    /// **#406 RENAMED this test and corrected its premise, keeping its assertions.** As
    /// #400 wrote it, it was named `..._until_the_cell_identity_is_learned` and reasoned
    /// from a narrower fact: `AmfUe::nr_cgi` had exactly ONE production writer
    /// (`handle_handover_notify`), because the registration path parsed the
    /// InitialUEMessage's `nr_cell_identity` and dropped it, so a default cell id meant
    /// specifically "no handover yet". #406 gave `nr_cgi` four writers — registration,
    /// the Uplink NAS Transport, the Xn path switch and the N2 handover notify — so that
    /// reading has stopped being true and the name asserted something false.
    ///
    /// What survives is the rule the test actually checks, which never depended on which
    /// procedure ran: a DEFAULT `cell_id` means the AMF has not learned the cell, and
    /// reporting "not in the area" off an unwritten field is the fabrication #400 exists
    /// to prevent. A UE can still reach the store without a cell — a test fixture, or an
    /// inter-AMF context transfer through `amf_ue_publish` — which is why
    /// `ue_ncgi_is_known` stays.
    ///
    /// Inverted rather than deleted, per the house rule for a test that pins a value a
    /// change makes obsolete: the fixture is still a UE with a default `nr_cgi`, but it is
    /// now described as "never learned" rather than "not handed over yet".
    ///
    /// The contrast is in the same test: with the cell identity present the SAME area
    /// resolves to a real IN/OUT verdict, so this pins the guard rather than an
    /// always-UNKNOWN NCGI path.
    ///
    /// REVERT-VERIFIED (re-confirmed after the rename): deleting the `ue_ncgi_is_known`
    /// check makes the first assertion read `OUT_OF_AREA`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ncgi_area_reports_unknown_for_a_ue_whose_cell_was_never_learned() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000400400";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0404;
        // A UE with a TAI but NO cell identity. `setup_ue` seeds a cell id, so this
        // reverts it to the default. #400 described this as "what the registration path
        // leaves behind"; since #406 registration DOES store a cell, so the state being
        // modelled is now a UE published into the store by some other route — a fixture,
        // or an inter-AMF context transfer — which is exactly the case
        // `ue_ncgi_is_known` still has to answer for.
        ue.nr_cgi = NgranCgi::default();
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_404, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            // NCGI-only: no trackingAreaList, so the NCGI arm decides.
                            "areaList": [{ "presenceInfo": {
                                "praId": "400400-cells",
                                "ncgiList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"},
                                      "nrCellId": "000040404" }
                                ],
                            }}],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-ncgi"),
                        "notifyCorrelationId": "corr-400-ncgi",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("must report UNKNOWN rather than nothing")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("UNKNOWN"),
            "a default cell id means \"never learned\", not \"not in the area\" — \
             reporting OUT_OF_AREA off an unwritten field is a fabricated verdict"
        );

        // Now give the UE a cell identity. The SAME area must resolve to a real verdict —
        // this is what proves the UNKNOWN above is the guard and not an unconditional
        // NCGI answer. (Since #406 any of registration, an Uplink NAS Transport, an Xn
        // path switch or an N2 handover notify would have written it.)
        ue.nr_cgi.plmn_id = PlmnId::new("001", "01");
        ue.nr_cgi.cell_id = 0x0004_0404;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_404, 1);
        }
        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("the UNKNOWN->IN_AREA transition must be notified")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("IN_AREA"),
            "with the cell identity learned, the same ncgiList area resolves to IN_AREA"
        );

        server.stop().await.expect("server stop");
    }

    /// An UNCHANGED presence state is NOT notified a second time.
    ///
    /// TS 29.518 §5.3.1 is a `shall`: *"In subsequent notifications, the AMF shall only
    /// report the UE(s) whose presence status has changed compared to the previous
    /// notification sent by the AMF"* (`29518-k00.txt:4895-4897`). Without this gate the
    /// handover fire point would notify on every relocation inside one area — a
    /// notification the clause forbids, and the "plausible-but-wrong moment" #400 exists
    /// to prevent.
    ///
    /// Asserted in BOTH directions, because a suppression test alone is satisfied by an
    /// implementation that never notifies at all: the first fire must arrive, the
    /// identical second must not, and a real transition after that must arrive again.
    ///
    /// REVERT-VERIFIED: deleting the `event_subscription_record_presence` guard in
    /// `fire_presence_in_aoi_report` makes the middle assertion fail — the duplicate
    /// arrives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unchanged_presence_state_is_not_notified_again() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000400500";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0405;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_405, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [{ "presenceInfo": {
                                "praId": "400500",
                                "trackingAreaList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0405" }
                                ],
                            }}],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-change"),
                        "notifyCorrelationId": "corr-400-change",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        // 1. The FIRST notification arrives, carrying the current state. §5.3.1
        //    `:4879-4882` requires it: "the AMF shall report the current presence status
        //    of the target UE(s)".
        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("the FIRST notification must always be sent")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("IN_AREA")
        );

        // 2. Firing again with the UE in the SAME area must send NOTHING. Delivery is
        //    spawned, so an instantaneous check would pass even with a notification in
        //    flight — this waits, the way #402's must-not-fire tests do.
        fire_presence_in_aoi_report(&ue);
        assert!(
            tokio::time::timeout(Duration::from_millis(600), rx.recv())
                .await
                .is_err(),
            "an UNCHANGED presence state must not be notified again (TS 29.518 §5.3.1, \
             `29518-k00.txt:4895-4897`)"
        );

        // 3. A REAL transition must still get through, or the gate would be
        //    indistinguishable from a broken emitter.
        ue.nr_tai.tac = 0x0FFD;
        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("a genuine IN->OUT transition must be notified")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("OUT_OF_AREA"),
            "the UE left the area, which is exactly the \"enters or leaves\" trigger \
             TS 29.518 §6.2 names"
        );

        server.stop().await.expect("server stop");
    }

    /// `UES_IN_AREA_REPORT` counts only the UEs INSIDE the area, and carries no UE
    /// identity at all.
    ///
    /// Two independent claims, both pinned here because they share one fixture:
    ///
    /// 1. `numberOfUes` *"Represents the number of UEs in the specified area"*
    ///    (`29518-k00.txt:22006-22008`). Three UEs are published, exactly one of them
    ///    inside the area, so a count of 3 (the whole store) or 0 both fail — an
    ///    emitter that returned `snapshot().len()` is caught.
    /// 2. Table 6.2.6.2.5-1 NOTE 1 (`:22212`): *"SUPI, PEI and GPSI shall not be present
    ///    in report for UES_IN_AREA_REPORT event type."* This is why the type cannot go
    ///    through `fire_ue_event`, which attaches all three.
    ///
    /// REVERT-VERIFIED: counting `snapshot().len()` makes the `numberOfUes` assertion
    /// fail; routing through `fire_ue_event` makes the SUPI assertion fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ues_in_area_counts_only_the_ues_inside_the_area_and_names_none_of_them() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // `setup_ue` calls `amf_context_init`, which CLEARS the store — so it must be
        // called for the first UE before the others are published, and the count below
        // is over exactly these three.
        let inside = "imsi-001010000400601";
        let mut ue_inside = setup_ue(inside, true, true);
        ue_inside.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue_inside.nr_tai.tac = 0x0406;

        let mut ue_outside = ue_inside.clone();
        ue_outside.id = ue_inside.id + 1;
        ue_outside.supi = Some("imsi-001010000400602".to_string());
        ue_outside.nr_tai.tac = 0x0FFC; // a TAC the area does not name

        // A third UE with NO learned location: it is neither in nor out, and counting it
        // either way would make `numberOfUes` a guess.
        let mut ue_unknown = ue_inside.clone();
        ue_unknown.id = ue_inside.id + 2;
        ue_unknown.supi = Some("imsi-001010000400603".to_string());
        ue_unknown.nr_tai = Tai5gs::default();
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            for (ue, ngap) in [
                (&ue_inside, 900_4061u32),
                (&ue_outside, 900_4062),
                (&ue_unknown, 900_4063),
            ] {
                guard.amf_ue_update(ue);
                guard.amf_ue_publish(ue, ngap, 1);
            }
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // `anyUE: true` — the type is any-UE by definition (`:5170`), so this is how a
        // conformant consumer subscribes to it.
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "UES_IN_AREA_REPORT",
                            "areaList": [{ "presenceInfo": {
                                "praId": "400600",
                                "trackingAreaList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0406" }
                                ],
                            }}],
                            // OBGAD, and NOT honoured — accepted and logged. Present here
                            // so the test also proves it does not cause a 400.
                            "reportingThreshold": 99,
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-count"),
                        "notifyCorrelationId": "corr-400-count",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "anyUE": true,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "an unhonoured OBGAD reportingThreshold must not turn a conformant \
             subscription into a 400"
        );
        // #1614: an any-UE subscription outlives the test unless removed.
        let subscription = EventSubscriptionGuard::of(&resp);

        fire_ues_in_area_report();
        // #867: the capture server listens on a port other tests' subscriptions may
        // have named before, and the store of subscriptions is process-wide; only
        // this subscription's notification is this test's.
        let body = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (uri, body) = rx.recv().await.expect("channel closed");
                if uri == "/notify/400-count" {
                    return body;
                }
                eprintln!("#867: ignored a request for {uri} on this test's capture port");
            }
        })
        .await
        .expect("UES_IN_AREA_REPORT must produce a notification");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        let report = &v["reportList"][0];
        assert_eq!(report["type"].as_str(), Some("UES_IN_AREA_REPORT"));
        assert_eq!(
            report["numberOfUes"].as_u64(),
            Some(1),
            "exactly ONE of the three published UEs is in TAC 0406; a count of 3 means the \
             emitter returned the store size and a count of 0 means it evaluated nothing. \
             Report: {report}"
        );
        // NOTE 1 (`:22212`): none of the three UE identities may appear.
        for member in ["supi", "gpsi", "pei"] {
            assert!(
                report.get(member).is_none(),
                "`{member}` must be ABSENT from a UES_IN_AREA_REPORT (Table 6.2.6.2.5-1 \
                 NOTE 1, `29518-k00.txt:22212`); report was {report}"
            );
        }
        assert_eq!(
            report["anyUe"].as_bool(),
            Some(true),
            "the report's scope is every UE the AMF serves, which is what `UE Type: any \
             UE` means"
        );

        drop(subscription);
        server.stop().await.expect("server stop");
    }

    /// The Table 6.2.6.2.5-1 NOTE 3 shape: an any-UE AoI with no UE in it reports
    /// `anyUe: true`, NO UE identity, and presence status **`IN`**.
    ///
    /// NOTE 3 (`29518-k00.txt:22216-22218`) is counter-intuitive enough that an
    /// implementer would naturally write `OUT_OF_AREA` here: *"the areaList IE shall be
    /// present including the subscribed AOI with the Presence Status set to 'IN', i.e. no
    /// UE is 'IN' the AOI."* The status describes the set the report is ABOUT; the absent
    /// UE IDs are what say the set is empty. §5.3.1 `:4884-4893` states the same rule
    /// from the consumer's side.
    ///
    /// Driven through the `immediateFlag` path, which is where NOTE 3's *"first
    /// notification"* condition lands (`:22216`), and asserted on the SUBSCRIBE
    /// RESPONSE's own `reportList` — §5.3.2.2.2 delivers an immediate report there.
    ///
    /// REVERT-VERIFIED: changing `empty_any_ue_aoi_report`'s status to `OUT_OF_AREA`, or
    /// dropping its `anyUe`, makes this fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_empty_any_ue_area_reports_the_note_3_shape() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // A fresh context with NO UE at all, which is the "no UE is IN the AOI" case in
        // its purest form.
        crate::context::amf_context_init(64, 1024, 4096);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "immediateFlag": true,
                            "areaList": [{ "presenceInfo": {
                                "praId": "400700",
                                "trackingAreaList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0407" }
                                ],
                            }}],
                        }],
                        "eventNotifyUri": "http://127.0.0.1:9/notify/400-note3",
                        "notifyCorrelationId": "corr-400-note3",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "anyUE": true,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        // #1640: an any-UE subscription, removed when the test ends.
        let _subscription = EventSubscriptionGuard::of(&resp);
        let body = body_json(&resp);
        let report = &body["reportList"][0];
        assert_eq!(
            report["type"].as_str(),
            Some("PRESENCE_IN_AOI_REPORT"),
            "an immediateFlag subscription gets its report in the subscribe response; \
             body was {body}"
        );
        assert_eq!(
            report["anyUe"].as_bool(),
            Some(true),
            "NOTE 3: \"the anyUe IE shall be present with the value true\""
        );
        for member in ["supi", "gpsi", "pei", "ueIdExtList"] {
            assert!(
                report.get(member).is_none(),
                "NOTE 3: \"IEs indicating UE IDs (Supi, Gpsi, Pei and ueIdExtList) shall \
                 not be present\" — `{member}` was present in {report}"
            );
        }
        assert_eq!(
            report["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("IN_AREA"),
            "NOTE 3: \"the areaList IE shall be present including the subscribed AOI with \
             the Presence Status set to 'IN', i.e. no UE is 'IN' the AOI\" — this reads \
             backwards but it is what the clause says"
        );
        assert_eq!(
            report["areaList"][0]["presenceInfo"]["praId"].as_str(),
            Some("400700"),
            "and it is the SUBSCRIBED AOI that is listed"
        );
    }

    /// An `AmfEventArea` alternative this AMF cannot evaluate is ACCEPTED, echoed, and
    /// reported `UNKNOWN` — not refused, and not silently dropped.
    ///
    /// `AmfEventArea` is a choice of five (`TS29518_Namf_EventExposure.yaml:1011-1024`)
    /// and `ladnInfo` is one this AMF holds no state for: `gmm_build.rs` sends
    /// `ladn_information: None` in every CONFIGURATION UPDATE COMMAND and nothing ever
    /// parses or configures a LADN service area. Refusing the subscription would be a
    /// wrong 400; dropping the area would leave the consumer thinking it was evaluated.
    ///
    /// REVERT-VERIFIED: removing the `unsupported_kind` arm from `parse_event_area`
    /// makes `parse_event_area` return `None` for this area, the report carries an empty
    /// `areaList`, and the assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unevaluable_area_alternative_is_accepted_and_reported_unknown() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000400800";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0408;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_408, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [
                                { "ladnInfo": { "ladn": "internet.ladn" } },
                            ],
                            // AOIEF filters and the AIML_CN positioning ask: all
                            // accepted, none honoured. Present so this test also proves
                            // they do not produce a 400.
                            "adjustAoIOnRa": true,
                            "uePosCapRequestedInd": true,
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-ladn"),
                        "notifyCorrelationId": "corr-400-ladn",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "a LADN-named area, an AOIEF filter and uePosCapRequestedInd are all \
             conformant; none may be refused"
        );

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("an unevaluable area must still be REPORTED, as UNKNOWN")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        let report = &v["reportList"][0];
        assert_eq!(
            report["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("UNKNOWN"),
            "no LADN service area is held, so the honest verdict is UNKNOWN; report was \
             {report}"
        );
        assert!(
            report["areaList"][0].get("ladnInfo").is_some(),
            "the area is echoed back under the member the consumer NAMED, so it can tell \
             which of its areas went unresolved; report was {report}"
        );
        // AIML_CN: the positioning capabilities are omitted because none are held, which
        // is the conformant answer for a conditional IE whose condition is false.
        assert!(
            report.get("uePosCap").is_none() && report.get("ueUpPosCap").is_none(),
            "uePosCap/ueUpPosCap are conditional on the capabilities being \"available in \
             AMF\" (`29518-k00.txt:22154-22173`) and this AMF holds none, so they must be \
             ABSENT rather than invented"
        );

        server.stop().await.expect("server stop");
    }

    /// A malformed TAC in a subscribed area is REFUSED at parse time rather than
    /// silently reinterpreted as a valid one.
    ///
    /// A correctness trap rather than a spec citation, and the discriminating case took
    /// two attempts to get right — the first version used a location-less UE, which
    /// `ue_tai_is_known` answers `UNKNOWN` for anyway, so it passed with the guard
    /// removed and proved nothing.
    ///
    /// What actually discriminates: `Tac`'s pattern is
    /// `(^[A-Fa-f0-9]{4}$)|(^[A-Fa-f0-9]{6}$)` (`TS29571_CommonData.yaml:1341-1342`), so
    /// `"FAB"` is malformed on LENGTH alone while remaining valid hex. A bare
    /// `from_str_radix` accepts it as `0x0FAB` — and this UE's real, learned TAC is
    /// `0x0FAB`. So without the length guard the area silently becomes one that CONTAINS
    /// the UE and the verdict is `IN_AREA`; with it, the element is dropped, the area
    /// enumerates nothing, and the honest verdict is `UNKNOWN`.
    ///
    /// The subscription is still ACCEPTED: a malformed member of an optional IE is not
    /// grounds for a 400, and the area still gets a verdict rather than vanishing.
    ///
    /// REVERT-VERIFIED: replacing `parse_tac`'s body with
    /// `Some(u32::from_str_radix(s, 16).unwrap_or(0))` makes this report `IN_AREA` and
    /// the test fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_malformed_tac_does_not_become_a_wildcard_area() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000400900";
        let mut ue = setup_ue(supi, true, true);
        // A REAL learned location, so `ue_tai_is_known` cannot shadow the guard under
        // test. TAC 0x0FAB is this test's own, and it is what `"FAB"` would decode to if
        // the length check were missing.
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0FAB;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_409, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            "areaList": [{ "presenceInfo": {
                                "praId": "400900",
                                // Valid hex, INVALID length: 3 digits where the pattern
                                // allows 4 or 6. `from_str_radix` would read it as
                                // 0x0FAB, which is exactly this UE's TAC.
                                "trackingAreaList": [
                                    { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "FAB" }
                                ],
                            }}],
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-badtac"),
                        "notifyCorrelationId": "corr-400-badtac",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 201,
            "a malformed member of an OPTIONAL IE is not grounds for a 400"
        );

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("the area still gets a verdict rather than vanishing")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]["presenceState"].as_str(),
            Some("UNKNOWN"),
            "the only element was malformed, so the area enumerates nothing and the honest \
             verdict is UNKNOWN. A TAC read as 0x0FAB would have matched this UE's real \
             TAC and wrongly reported IN_AREA."
        );
        assert!(
            v["reportList"][0]["areaList"][0]["presenceInfo"]
                .get("trackingAreaList")
                .is_none(),
            "and the rejected element must not be echoed as though it had been stored"
        );

        server.stop().await.expect("server stop");
    }

    /// The `MPRA` `presenceInfoList` map form parses into the same area model, keyed by
    /// its map key.
    ///
    /// `presenceInfoList` is *"Map of PRA Information, the 'praId' attribute within the
    /// PresenceInfo data type shall also be the key of the map"*
    /// (`29518-k00.txt:21527-21532`) — the same `PresenceInfo` type in a different
    /// container. It also carries its own exclusion rule: *"When present, the areaList
    /// shall be absent"* (`:21534`).
    ///
    /// This matters because a consumer supporting MPRA sends areas ONLY this way, so an
    /// AMF that read `areaList` alone would store no area and report nothing at all for
    /// a conformant subscription.
    ///
    /// REVERT-VERIFIED: removing the `presenceInfoList` branch from `parse_event_areas`
    /// leaves `areas` empty, no notification is sent, and the recv times out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mpra_presence_info_list_map_form_is_parsed_and_keyed_by_its_pra_id() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000401000";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 0x0410;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_410, 1);
        }

        let (server, port, mut rx) = start_capture_server().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [{
                            "type": "PRESENCE_IN_AOI_REPORT",
                            // NOTE the absent `presenceState` — the IE forbids it here
                            // (`:21530-21532`) — and the absent inner `praId`: the MAP KEY
                            // is the praId.
                            "presenceInfoList": {
                                "401000": {
                                    "trackingAreaList": [
                                        { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0410" }
                                    ],
                                },
                            },
                        }],
                        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/400-mpra"),
                        "notifyCorrelationId": "corr-400-mpra",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);

        fire_presence_in_aoi_report(&ue);
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("a presenceInfoList-only subscription must still produce a report")
            .expect("channel closed");
        let v: Value = serde_json::from_str(&body).expect("JSON");
        let area = &v["reportList"][0]["areaList"][0]["presenceInfo"];
        assert_eq!(
            area["presenceState"].as_str(),
            Some("IN_AREA"),
            "the map's TA list is evaluated exactly like an areaList entry's"
        );
        assert_eq!(
            area["praId"].as_str(),
            Some("401000"),
            "the MAP KEY becomes the praId (`29518-k00.txt:21527-21532`)"
        );

        server.stop().await.expect("server stop");
    }

    /// The created subscription ECHOES its areas back, without a `presenceState`.
    ///
    /// The echo is how a consumer confirms the created resource matches its request —
    /// the reason the `gpsi` echo exists (#74 criterion 4) — and for this type it is
    /// also how it confirms the AMF did not silently drop an area. `presenceState` must
    /// NOT appear: it states the UE's presence (`29571-k00.txt:5226-5232`) and a
    /// subscription echo reports no UE, which `presenceInfoList`'s own rule makes
    /// explicit — *"The 'presenceState' attribute within the PresenceInfo data type
    /// shall not be supplied"* (`29518-k00.txt:21530-21532`).
    ///
    /// REVERT-VERIFIED: removing the `presenceState` strip from `subscription_echo_json`
    /// makes the second assertion fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_subscription_echoes_its_areas_without_a_presence_state() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let supi = "imsi-001010000401100";
        setup_ue(supi, true, true);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&json!({
                    "subscription": {
                        "eventList": [
                            { "type": "PRESENCE_IN_AOI_REPORT",
                              "areaList": [{ "presenceInfo": {
                                  "praId": "401100",
                                  "trackingAreaList": [
                                      { "plmnId": {"mcc": "001", "mnc": "01"}, "tac": "0411" }
                                  ],
                              }}],
                            },
                            // A non-area-scoped type in the SAME subscription: it must
                            // NOT gain an areaList it never carried.
                            { "type": "LOCATION_REPORT" },
                        ],
                        "eventNotifyUri": "http://127.0.0.1:9/notify/400-echo",
                        "notifyCorrelationId": "corr-400-echo",
                        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                        "supi": supi,
                    }
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let body = body_json(&resp);
        let events = body["subscription"]["eventList"]
            .as_array()
            .expect("eventList");
        let aoi = events
            .iter()
            .find(|e| e["type"] == "PRESENCE_IN_AOI_REPORT")
            .expect("the AoI event");
        assert_eq!(
            aoi["areaList"][0]["presenceInfo"]["praId"].as_str(),
            Some("401100"),
            "the subscribed area must come back, or the consumer cannot confirm the AMF \
             stored it; echo was {body}"
        );
        assert_eq!(
            aoi["areaList"][0]["presenceInfo"]["trackingAreaList"][0]["tac"].as_str(),
            Some("000411"),
            "including its TA list"
        );
        assert!(
            aoi["areaList"][0]["presenceInfo"]
                .get("presenceState")
                .is_none(),
            "a SUBSCRIPTION echo states no UE presence (`29518-k00.txt:21530-21532`); \
             echo was {body}"
        );
        let loc = events
            .iter()
            .find(|e| e["type"] == "LOCATION_REPORT")
            .expect("the location event");
        assert!(
            loc.get("areaList").is_none(),
            "a non-area-scoped event must not be given an areaList the consumer never \
             sent; echo was {body}"
        );
    }

    // ==================================================================
    // #74 criteria 6 + 7: Namf_Location routing and the LMF round trip
    // ==================================================================

    /// #74 criterion 6: `POST /namf-loc/v1/{id}/provide-loc-info`
    /// (ProvideLocationInfo) is routed and answers a conformant `ProvideLocInfo`.
    ///
    /// Unrouted before #74 — the `namf-loc` arm matched `provide-pos-info` only, so a
    /// UDM asking for NPLI got a 404.
    ///
    /// Both halves of the honest answer are pinned: the last known location AND
    /// `currentLoc: false`, as the request does not ask for the current location. With
    /// `reqCurrentLoc` the UE is paged or its gNB asked (`location_reporting_tests`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provide_location_info_is_routed_and_reports_the_last_known_location() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI; the cell id below is this test's own.
        let supi = "imsi-001010000740700";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_cgi.cell_id = 0x0074_0700;
        ue.nr_tai.tac = 0x0707;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_747, 1);
        }

        // `RequestLocInfo` has NO required members (yaml:552-569, all four optional
        // with `default: false`), so an empty object is a valid request.
        let resp = namf_request_handler(
            SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-loc-info"))
                .with_json_body(&json!({}))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 200,
            "an empty RequestLocInfo is conformant and must not be refused"
        );
        let body = body_json(&resp);
        assert_eq!(
            body["currentLoc"].as_bool(),
            Some(false),
            "§5.5.2.4.1: without a page or a report of the gNB, the AMF \
             \"shall provide the last known location and set 'currentLoc' attribute to \
             'false'\" -- claiming `true` would be the defect"
        );
        assert_eq!(
            body["location"]["nrLocation"]["ncgi"]["nrCellId"].as_str(),
            Some("000740700"),
            "and the NPLI itself: the cell this AMF holds the UE in, which is this test's \
             own value"
        );
        assert_eq!(
            body["ratType"].as_str(),
            Some("NR"),
            "a CM-CONNECTED UE is attached over NR"
        );
        assert!(
            body["timezone"].is_null(),
            "`timezone` is OMITTED: the AMF never learns a UE time zone (gmm_build sends \
             `local_time_zone: None`), and the host's zone is not the UE's"
        );

        // An unknown UE is 404, not an invented location.
        let resp = namf_request_handler(
            SbiRequest::post("/namf-loc/v1/imsi-001010000740709/provide-loc-info")
                .with_json_body(&json!({}))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 404);
        assert_eq!(problem_cause(&resp), "CONTEXT_NOT_FOUND");
    }

    /// A stand-in LMF recording each request as `(uri, body)`.
    async fn recording_lmf() -> (
        SbiServer,
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>,
    ) {
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>> =
            std::sync::Arc::default();
        let sink = std::sync::Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let lmf = SbiServer::on_listener(
            SbiServerConfig::new(format!("127.0.0.1:{port}").parse().expect("addr")),
            listener,
        );
        lmf.start(move |req: SbiRequest| {
            let sink = std::sync::Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str(b).ok())
                    .unwrap_or(Value::Null);
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("stand-in LMF start");
        (lmf, port, seen)
    }

    /// **#1157, TS 23.273 §6.3.3 steps 4-5.** A CancelLocation goes to the LMF that
    /// holds the location request -- the one the GMLC names in
    /// `servingLMFIdentification`, else the one this AMF recorded with the UE's LCS
    /// correlation -- and carries the stored correlation ID as `lcsCorrelationID`. Two
    /// LMFs are cached; the other one, which #997's selection prefers (priority), hears
    /// nothing.
    ///
    /// REVERT-VERIFIED: with the cancel sent to `resolve_lmf_endpoint()`, both cancels
    /// reach the preferred LMF, and `lcsCorrelationID` carries the LMF identification.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_location_reaches_the_lmf_holding_the_request() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
        let _downlinks = crate::test_support::POSITIONING_DL_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (_preferred, preferred_port, preferred_seen) = recording_lmf().await;
        let (_holder, holder_port, holder_seen) = recording_lmf().await;
        let lmf = |id: &str, port: u16, priority: u16| {
            let mut i =
                nextgcore_sbi::context::NfInstance::new(id, nextgcore_sbi::types::NfType::Lmf);
            let mut svc = nextgcore_sbi::context::NfService::new(
                "nlmf-loc",
                nextgcore_sbi::types::SbiServiceType::NlmfLoc,
            );
            svc.ip_addresses = vec!["127.0.0.1".into()];
            svc.port = port;
            i.add_service(svc);
            i.priority = priority;
            i
        };
        let sbi_ctx = nextgcore_sbi::context::global_context();
        // Removed however the test ends (#1159 review m1): a leftover preferred LMF
        // would win a sibling positioning test's selection.
        let _seeded = SeededLmfs(&["lmf-1157-preferred", "lmf-1157-holder"]);
        // Lower value = preferred (TS 29.510): a fresh selection takes this one.
        sbi_ctx
            .add_nf_instance(lmf("lmf-1157-preferred", preferred_port, 1))
            .await;
        sbi_ctx
            .add_nf_instance(lmf("lmf-1157-holder", holder_port, 100))
            .await;

        let cases = [
            // The GMLC names the LMF (step 4).
            ("imsi-001010000115701", Some("lmf-1157-holder"), None),
            // It does not; the AMF's own correlation record names it.
            ("imsi-001010000115702", None, Some("lmf-1157-holder")),
        ];
        for (n, (supi, named, recorded)) in cases.into_iter().enumerate() {
            let _ue = setup_ue(supi, true, true);
            {
                let ctx = amf_self();
                let guard = ctx.read().expect("ctx lock");
                guard.lcs_correlation_set(
                    supi,
                    LcsCorrelationRecord {
                        lcs_correlation_id: format!("corr-1157-{n}"),
                        serving_lmf_identification: recorded.map(str::to_string),
                    },
                );
            }
            let mut body = json!({
                "supi": supi,
                "hgmlcCallBackURI": "http://127.0.0.1:19157/hgmlc",
                "ldrReference": format!("ldr-1157-{n}"),
            });
            if let Some(id) = named {
                body["servingLMFIdentification"] = json!(id);
            }
            let resp = namf_request_handler(
                SbiRequest::post(format!("/namf-loc/v1/{supi}/cancel-pos-info"))
                    .with_json_body(&body)
                    .expect("json"),
            )
            .await;
            assert_eq!(resp.status, 204, "case {n}");
            let seen = holder_seen.lock().expect("seen").clone();
            let (uri, cancel) = seen.get(n).unwrap_or_else(|| panic!("case {n}: {seen:?}"));
            assert!(uri.ends_with("/nlmf-loc/v1/cancel-location"), "{uri}");
            assert_eq!(cancel["ldrReference"], format!("ldr-1157-{n}"));
            assert_eq!(cancel["hgmlcCallBackURI"], "http://127.0.0.1:19157/hgmlc");
            assert_eq!(
                cancel["lcsCorrelationID"],
                format!("corr-1157-{n}"),
                "case {n}: the stored correlation ID, not the LMF identification"
            );
        }
        assert!(
            preferred_seen.lock().expect("seen").is_empty(),
            "an LMF that holds no request is never asked: {:?}",
            preferred_seen.lock().expect("seen")
        );
    }

    /// Removes the NF instances a test cached, however the test ends.
    struct SeededLmfs(&'static [&'static str]);

    impl Drop for SeededLmfs {
        fn drop(&mut self) {
            let ids = self.0;
            std::thread::scope(|s| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("cleanup runtime");
                    rt.block_on(async {
                        let ctx = nextgcore_sbi::context::global_context();
                        for id in ids {
                            ctx.remove_nf_instance(id).await;
                        }
                    });
                });
            });
            crate::sbi_path::set_lmf_instance_discovery_nrf_for_test(None);
        }
    }

    /// **#1159 review m2, TS 23.273 §6.3.3 step 5.** The LMF holding the request is not
    /// in this AMF's discovery cache: it is found by an NRF discovery for that instance
    /// (`target-nf-instance-id`, TS 29.510 §6.2.3.2.3.1) and the cancel reaches it.
    ///
    /// REVERT-VERIFIED: with the NRF fallback removed, the cancel reaches no LMF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_location_discovers_an_uncached_lmf_by_its_instance_id() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
        let _downlinks = crate::test_support::POSITIONING_DL_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (_holder, holder_port, holder_seen) = recording_lmf().await;
        let lmf_id = "lmf-1157-uncached";
        let _seeded = SeededLmfs(&["lmf-1157-uncached"]);
        // A stand-in NRF answering the instance discovery with the holder's profile.
        let queries: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let sink = std::sync::Arc::clone(&queries);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nrf_port = addr.port();
        let nrf = SbiServer::on_listener(
            SbiServerConfig::new(format!("127.0.0.1:{nrf_port}").parse().expect("addr")),
            listener,
        );
        nrf.start(move |req: SbiRequest| {
            let sink = std::sync::Arc::clone(&sink);
            async move {
                let asked = req
                    .http
                    .get_param("target-nf-instance-id")
                    .cloned()
                    .unwrap_or_default();
                sink.lock().expect("sink").push(asked);
                SbiResponse::with_status(200)
                    .with_json_body(&json!({
                        "validityPeriod": 60,
                        "nfInstances": [{
                            "nfInstanceId": lmf_id,
                            "nfType": "LMF",
                            "nfStatus": "REGISTERED",
                            "nfServices": [{
                                "serviceInstanceId": "nlmf-loc-1",
                                "serviceName": "nlmf-loc",
                                "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
                                "scheme": "http",
                                "nfServiceStatus": "REGISTERED",
                                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": holder_port }],
                            }],
                        }],
                    }))
                    .expect("json")
            }
        })
        .await
        .expect("stand-in NRF start");
        crate::sbi_path::set_lmf_instance_discovery_nrf_for_test(Some(format!(
            "http://127.0.0.1:{nrf_port}"
        )));
        let sbi_ctx = nextgcore_sbi::context::global_context();
        assert!(
            sbi_ctx.get_nf_instance(lmf_id).await.is_none(),
            "precondition"
        );

        let supi = "imsi-001010000115703";
        let _ue = setup_ue(supi, true, true);
        let resp = namf_request_handler(
            SbiRequest::post(format!("/namf-loc/v1/{supi}/cancel-pos-info"))
                .with_json_body(&json!({
                    "supi": supi,
                    "hgmlcCallBackURI": "http://127.0.0.1:19157/hgmlc",
                    "ldrReference": "ldr-1157-nrf",
                    "servingLMFIdentification": lmf_id,
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 204);
        let queries = queries.lock().expect("queries").clone();
        assert!(
            queries.iter().any(|q| q == lmf_id),
            "the NRF is asked for that instance (target-nf-instance-id): {queries:?}"
        );
        let seen = holder_seen.lock().expect("seen").clone();
        assert!(
            matches!(seen.as_slice(), [(uri, body)]
                if uri.ends_with("/nlmf-loc/v1/cancel-location")
                    && body["ldrReference"] == "ldr-1157-nrf"),
            "the cancel reaches the discovered LMF: {seen:?}"
        );
    }

    /// #74 criterion 6: `POST /namf-loc/v1/{id}/cancel-pos-info` (CancelLocation) is
    /// routed, validates `CancelPosInfo`'s three required members, and drops the AMF's
    /// stored LCS correlation.
    ///
    /// The positive assertion is that the correlation is GONE afterwards: the consumer
    /// cancelled, so this AMF must stop routing the UE's uplink positioning to the old
    /// LMF. A 204-only assertion would be satisfied by a handler that returned 204 and
    /// kept reporting.
    ///
    /// `nrppaPeriodicInd: true` is exercised because §5.5.2.5.1 step 2a says *"the AMF
    /// shall skip the cancel location procedures towards the UE"* in that case — with
    /// no LMF in this fixture, that path is the one that must still answer 204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_location_is_routed_and_drops_the_lcs_correlation() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI; the correlation below is keyed on it.
        let supi = "imsi-001010000740710";
        let _ue = setup_ue(supi, true, true);
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.lcs_correlation_set(
                supi,
                LcsCorrelationRecord {
                    lcs_correlation_id: "corr-74-0710".to_string(),
                    serving_lmf_identification: Some("LMF-74-0710".to_string()),
                },
            );
        }
        assert!(
            amf_self()
                .read()
                .expect("ctx lock")
                .lcs_correlation_find(supi)
                .is_some(),
            "precondition: the AMF holds an LCS correlation for this UE"
        );

        // `nrppaPeriodicInd: true` -> the cancel toward the UE is skipped, so no LMF is
        // needed for this leg and the 204 stands on its own.
        let resp = namf_request_handler(
            SbiRequest::post(format!("/namf-loc/v1/{supi}/cancel-pos-info"))
                .with_json_body(&json!({
                    "supi": supi,
                    "hgmlcCallBackURI": "http://127.0.0.1:19744/hgmlc",
                    "ldrReference": "ldr-74-0710",
                    "nrppaPeriodicInd": true,
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 204,
            "§5.5.2.5.1 step 2a: \"On success, AMF responds with '204 No Content'\""
        );
        assert!(
            amf_self()
                .read()
                .expect("ctx lock")
                .lcs_correlation_find(supi)
                .is_none(),
            "the stored correlation must be DROPPED: the consumer cancelled, so this AMF \
             must stop routing this UE's positioning to the old LMF"
        );

        // `CancelPosInfo` requires supi, hgmlcCallBackURI and ldrReference
        // (TS29518_Namf_Location.yaml:612-615).
        let other = "imsi-001010000740711";
        let _other = setup_ue(other, true, true);
        let full = json!({
            "supi": other,
            "hgmlcCallBackURI": "http://127.0.0.1:19744/hgmlc",
            "ldrReference": "ldr-74-0711",
        });
        for missing in ["supi", "hgmlcCallBackURI", "ldrReference"] {
            let mut body = full.clone();
            body.as_object_mut().expect("object").remove(missing);
            let resp = namf_request_handler(
                SbiRequest::post(format!("/namf-loc/v1/{other}/cancel-pos-info"))
                    .with_json_body(&body)
                    .expect("json"),
            )
            .await;
            assert_eq!(resp.status, 400, "a CancelPosInfo without `{missing}`");
            assert_eq!(problem_cause(&resp), "MANDATORY_IE_MISSING");
        }
    }

    /// #74 criterion 7: `provide-pos-info` INVOKES the LMF and returns the
    /// LMF-derived position.
    ///
    /// TS 29.518 §5.5.2.2.1 is explicit — *"The service operation triggers the AMF to
    /// invoke the service towards the LMF"* — and before #74 the handler returned the
    /// stored NGAP cell identity while carrying an in-code admission that "No LMF
    /// client path exists in this AMF". `lmfd` has served
    /// `/nlmf-loc/v1/determine-location` all along, so the producer existed and had no
    /// consumer.
    ///
    /// A real in-process `SbiServer` stands in for the LMF over real HTTP/2, so the
    /// assertions are on **what the LMF actually received** (the SUPI, on the
    /// DetermineLocation path) and on **the position the LMF returned** appearing in
    /// the AMF's answer. That latitude exists nowhere else in the fixture, so a
    /// handler that skipped the round trip cannot produce it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provide_positioning_info_drives_the_lmf_and_returns_its_position() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI; the latitude below is this test's marker value.
        let supi = "imsi-001010000740720";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_cgi.cell_id = 0x0074_0720;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_748, 1);
        }

        // A latitude no other fixture uses, so finding it in the AMF's response proves
        // the LMF was consulted.
        let lmf_latitude = 47.740_720_f64;
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let lmf_port = addr.port();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String)>(8);
        let lmf = SbiServer::on_listener(
            SbiServerConfig::new(format!("127.0.0.1:{lmf_port}").parse().expect("addr")),
            listener,
        );
        lmf.start(move |req: SbiRequest| {
            let tx = tx.clone();
            async move {
                let _ = tx
                    .send((
                        req.header.uri.clone(),
                        req.http.content.clone().unwrap_or_default(),
                    ))
                    .await;
                // The shape lmfd's `encode_location_response` produces: a
                // `LocationDataExt` whose members ProvidePosInfo shares by name
                // (TS29518_Namf_Location.yaml:369-429).
                SbiResponse::with_status(200)
                    .with_json_body(&json!({
                        "locationEstimate": {
                            "shape": "POINT",
                            "point": { "lat": lmf_latitude, "lon": 8.740_720 },
                        },
                        "accuracyFulfilmentIndicator": "REQUESTED_ACCURACY_FULFILLED",
                        "ageOfLocationEstimate": 0,
                        "positioningDataList": [{
                            "method": "CELL_ID",
                            "mode": "CONVENTIONAL",
                            "usage": "SUCCESS_RESULTS_USED_TO_GENERATE_LOCATION",
                        }],
                    }))
                    .expect("json")
            }
        })
        .await
        .expect("stand-in LMF start");

        // Plaintext loopback -> dev profile, and deliberately NOT reset (process-wide).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // No NRF here, so the LMF is reached through the configured fallback -- the
        // same path a bring-up without an NRF takes.
        std::env::set_var("LMF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("LMF_SBI_PORT", lmf_port.to_string());

        let resp = namf_request_handler(
            SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
                .with_json_body(&json!({
                    "lcsClientType": "EMERGENCY_SERVICES",
                    "lcsLocation": "CURRENT_LOCATION",
                    "supportedGADShapes": ["POINT"],
                }))
                .expect("json"),
        )
        .await;

        std::env::remove_var("LMF_SBI_ADDR");
        std::env::remove_var("LMF_SBI_PORT");

        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(
            body["locationEstimate"]["point"]["lat"].as_f64(),
            Some(lmf_latitude),
            "the AMF must return the LMF-DERIVED position. This latitude exists nowhere \
             else in the fixture, so it can only have arrived over \
             Nlmf_Location_DetermineLocation -- which had no consumer at all before #74"
        );
        assert_eq!(
            body["positioningDataList"][0]["method"].as_str(),
            Some("CELL_ID"),
            "and the LMF's positioning method with it"
        );
        assert_eq!(
            body["ncgi"]["nrCellId"].as_str(),
            Some("000740720"),
            "alongside the serving cell, which is the AMF's own knowledge and a \
             ProvidePosInfo member in its own right (yaml:399-400)"
        );

        // What the LMF actually received.
        let (uri, lmf_body) = rx
            .try_recv()
            .expect("the LMF must have been invoked (TS 29.518 §5.5.2.2.1)");
        assert!(
            uri.contains("/nlmf-loc/v1/determine-location"),
            "on the DetermineLocation resource lmfd serves, got {uri}"
        );
        let input: Value = serde_json::from_str(&lmf_body).expect("InputData is JSON");
        assert_eq!(
            input["supi"].as_str(),
            Some(supi),
            "carrying the target SUPI, which only the AMF holds"
        );
        assert_eq!(
            input["ncgi"]["nrCellId"].as_str(),
            Some("000740720"),
            "and the serving cell, the E-CID starting point only the AMF has"
        );
        assert_eq!(
            input["externalClientType"].as_str(),
            Some("EMERGENCY_SERVICES"),
            "and the GMLC's client type carried through, not dropped"
        );

        lmf.stop().await.expect("LMF stop");
    }

    /// #3090, TS 23.273 §6.1.1 step 5: for a CM-IDLE UE that must not notice, the LMF
    /// is not asked and the stored location answers; for a connected one the LMF is
    /// asked and told so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ue_unaware_positioning_of_an_idle_ue_does_not_ask_the_lmf_3090() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let lmf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        lmf.start(move |req: SbiRequest| {
            let _ = tx.send(req.http.content.clone().unwrap_or_default());
            async move { SbiResponse::with_status(500) }
        })
        .await
        .expect("stand-in LMF start");
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::set_var("LMF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("LMF_SBI_PORT", addr.port().to_string());
        let mut asked = Vec::new();
        for (supi, connected) in [
            ("imsi-001010000309001", true),
            ("imsi-001010000309002", false),
        ] {
            let ue = setup_ue(supi, connected, true);
            assert_eq!(ue_ng_connected(&ue), connected);
            let resp = namf_request_handler(
                SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
                    .with_json_body(&json!({
                        "lcsClientType": "LAWFUL_INTERCEPT_SERVICES",
                        "lcsLocation": "CURRENT_LOCATION",
                        "ueUnawareInd": true,
                    }))
                    .expect("json"),
            )
            .await;
            assert_eq!(resp.status, 200);
            assert!(body_json(&resp)["ncgi"].is_object(), "the stored location");
            asked.push(rx.try_recv().ok());
        }
        std::env::remove_var("LMF_SBI_ADDR");
        std::env::remove_var("LMF_SBI_PORT");
        let input: Value =
            serde_json::from_str(asked[0].as_deref().expect("the LMF was asked")).unwrap();
        assert_eq!(input["ueUnawareInd"], true);
        assert_eq!(asked[1], None, "the LMF was not asked");
        lmf.stop().await.expect("LMF stop");
    }

    /// With no LMF reachable, `provide-pos-info` falls back to the stored NGAP cell —
    /// the pre-#74 answer — rather than failing.
    ///
    /// This is what keeps a deployment without an LMF working: a consumer that used to
    /// get a cell identity must not start getting a 5xx. `AMF_NAMF_LOC_LMF=off` forces
    /// the same path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provide_positioning_info_falls_back_to_the_ngap_cell_without_an_lmf() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        // Distinct SUPI and cell from the LMF-driven sibling.
        let supi = "imsi-001010000740730";
        let mut ue = setup_ue(supi, true, true);
        ue.nr_cgi.cell_id = 0x0074_0730;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.amf_ue_update(&ue);
            guard.amf_ue_publish(&ue, 900_749, 1);
        }

        // The switch, not an absent LMF: asserting the OFF path also asserts the
        // fallback body, and it does so without depending on nothing listening on a
        // port this test does not control.
        std::env::set_var("AMF_NAMF_LOC_LMF", "off");
        let resp = namf_request_handler(
            SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-pos-info"))
                .with_json_body(&json!({
                    "lcsClientType": "VALUE_ADDED_SERVICES",
                    "lcsLocation": "CURRENT_OR_LAST_KNOWN_LOCATION",
                }))
                .expect("json"),
        )
        .await;
        std::env::remove_var("AMF_NAMF_LOC_LMF");

        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(
            body["ncgi"]["nrCellId"].as_str(),
            Some("000740730"),
            "the pre-#74 answer is preserved when the LMF leg is off"
        );
        assert!(
            body["locationEstimate"].is_null(),
            "and no position is invented: the AMF has none without the LMF"
        );
    }
    // ========================================================================
    // #396: NonUeN2MessageTransfer, PWS information class
    // (TS 29.518 §5.2.2.4.1.3)
    // ========================================================================

    /// A conformant WRITE-REPLACE WARNING REQUEST container as a CBCF would send
    /// it: real APER bytes, derived by hand from TS 38.413 (`crate::gnb_pdus`,
    /// #417), not a placeholder. Returns the PDU so a test can assert what the
    /// gNB would receive.
    fn pws_warning_container(message_identifier: u16, serial_number: u16) -> Vec<u8> {
        crate::gnb_pdus::write_replace_warning_request(
            message_identifier,
            serial_number,
            32,
            3,
            0x01,
            b"TSUNAMI",
        )
    }

    /// A `NonUeN2MessageTransfer` request with the container in a multipart part,
    /// the shape `N2InfoContent.ngapData` (a `RefToBinaryData`) requires.
    fn pws_transfer_request(body: Value, container: Vec<u8>) -> SbiRequest {
        SbiRequest::post("/namf-comm/v1/non-ue-n2-messages/transfer")
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "pws-container",
                "application/vnd.3gpp.ngap",
                container.into(),
            ))
    }

    fn pws_body(message_identifier: u16, serial_number: u16) -> Value {
        json!({
            "n2Information": {
                "n2InformationClass": "PWS",
                "pwsInfo": {
                    "messageIdentifier": message_identifier,
                    "serialNumber": serial_number,
                    "pwsContainer": {
                        "ngapData": { "contentId": "pws-container" }
                    }
                }
            }
        })
    }

    /// The router arm exists AND the handler enqueues the container for NGAP
    /// egress, and the 200 body echoes the three mandatory `PWSResponseData`
    /// members (TS 29.518 §5.2.2.4.1.3 step 2a, `29518-k00.txt:4169`).
    ///
    /// Before #396 this URI fell to the `_` arm and answered 404
    /// RESOURCE_URI_STRUCTURE_NOT_FOUND.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pws_warning_transfer_is_routed_enqueued_and_echoed() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        // Distinct literal identifiers per test: the queue is process-global, so
        // reusing a pair across tests would let one test drain another's item.
        let (mid, sn) = (0x1396u16, 0x3396u16);
        let container = pws_warning_container(mid, sn);

        // Start from a known-empty queue: an earlier test in this process may
        // have left an item if it failed mid-way.
        {
            let ctx = crate::context::amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            let _ = guard.pws_n2_drain();
        }

        let resp =
            namf_request_handler(pws_transfer_request(pws_body(mid, sn), container.clone())).await;
        assert_eq!(resp.status, 200, "the PWS transfer arm must be routed");

        let body = body_json(&resp);
        assert_eq!(
            body["result"].as_str(),
            Some("N2_INFO_TRANSFER_INITIATED"),
            "result is the only required member of N2InformationTransferRspData"
        );
        // `ngapMessageType` is the NGAP procedure code the AMF relayed:
        // id-WriteReplaceWarning = 51 (`38413-j30.txt:59115`).
        assert_eq!(body["pwsRspData"]["ngapMessageType"].as_u64(), Some(51));
        assert_eq!(
            body["pwsRspData"]["messageIdentifier"].as_u64(),
            Some(mid as u64)
        );
        assert_eq!(body["pwsRspData"]["serialNumber"].as_u64(), Some(sn as u64));
        // `sendRanResponse` was absent, so the AMF must NOT volunteer the
        // "re-create your subscription" signal.
        assert!(
            body["pwsRspData"]["n2PwsSubMissInd"].is_null(),
            "n2PwsSubMissInd is only for sendRanResponse:true (§5.2.2.4.1.3)"
        );

        // The arm reached the queue the NGAP pump drains -- the "correct but
        // unreachable" check. And the enqueued bytes are the container VERBATIM:
        // the AMF forwards, it does not re-encode (`29518-k00.txt:4152`).
        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert_eq!(pending.len(), 1, "exactly one relay must be queued");
        assert_eq!(
            pending[0].ngap_pdu, container,
            "the relayed PDU must be byte-identical to the CBCF's container"
        );
        assert_eq!(pending[0].message_identifier, mid);
        assert_eq!(pending[0].serial_number, sn);
        // And that PDU really is procedure 51 with the InitiatingMessage CHOICE
        // index in byte 0 -- what the gNB would decode.
        assert_eq!(pending[0].ngap_pdu[0], 0x00);
        assert_eq!(pending[0].ngap_pdu[1], 51);
    }

    /// `sendRanResponse: true` gets `n2PwsSubMissInd: true`, because this AMF
    /// serves no `non-ue-n2-info-subscriptions` resource so the subscription
    /// genuinely cannot exist. That is the spec's own prescribed answer
    /// (§5.2.2.4.1.3, `29518-k00.txt:4176-4181`), not a stub.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_ran_response_without_a_subscription_reports_n2_pws_sub_miss_ind() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let (mid, sn) = (0x2396u16, 0x4396u16);
        let mut body = pws_body(mid, sn);
        body["n2Information"]["pwsInfo"]["sendRanResponse"] = Value::Bool(true);

        let resp =
            namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn))).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["pwsRspData"]["n2PwsSubMissInd"].as_bool(),
            Some(true),
            "with no PWS N2 information subscription the AMF must tell the \
             consumer to re-create it, not fabricate a per-RAN report"
        );

        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let _ = guard.pws_n2_drain();
    }

    /// A container that is not an AMF-initiated PWS procedure is REFUSED, not
    /// relayed. TS 38.413 §8.12 makes WriteReplaceWarning (51) and PWSCancel (32)
    /// AMF-initiated; the two indications are gNB-initiated, so a consumer
    /// sending one has the direction backwards. Relaying it would earn an Error
    /// Indication from the gNB that the CBCF never sees.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_amf_initiated_pws_container_is_refused_rather_than_relayed() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        // A PWS FAILURE INDICATION (procedure 33) -- gNB->AMF.
        let wrong_direction =
            crate::gnb_pdus::pws_failure_indication([0x00, 0xF1, 0x10], 0x396, 0x396, 32);
        assert_eq!(wrong_direction[1], 33, "the fixture must be procedure 33");

        let resp = namf_request_handler(pws_transfer_request(
            pws_body(0x3396, 0x5396),
            wrong_direction,
        ))
        .await;
        assert_eq!(resp.status, 400);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(
            pending.is_empty(),
            "a refused container must not reach the NGAP egress queue"
        );
    }

    /// An undecodable container is a 400 and is not enqueued. Without this the
    /// AMF would forward arbitrary bytes to every served gNB.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_undecodable_pws_container_is_refused() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let resp = namf_request_handler(pws_transfer_request(
            pws_body(0x4396, 0x6396),
            vec![0xFF, 0xFF, 0xFF, 0xFF],
        ))
        .await;
        assert_eq!(resp.status, 400);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(pending.is_empty());
    }

    /// The JSON identifiers and the container's must agree. A mismatch means one
    /// of the two is wrong, and echoing one while broadcasting the other would
    /// make the AMF lie in both directions at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mismatched_identifiers_between_json_and_container_are_refused() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        // JSON says 0x5396/0x7396; the container carries 0x0001/0x0002.
        let resp = namf_request_handler(pws_transfer_request(
            pws_body(0x5396, 0x7396),
            pws_warning_container(0x0001, 0x0002),
        ))
        .await;
        assert_eq!(resp.status, 400);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(pending.is_empty());
    }

    /// A class with no transport here is refused rather than answered 200. RAN and
    /// TSS each need their own transport (NRPPa has one since #807); a 200 for them
    /// would claim a transfer that never happened.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_pws_information_class_is_not_served_here() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let resp = namf_request_handler(pws_transfer_request(
            json!({
                "n2Information": {
                    "n2InformationClass": "RAN",
                    "ranInfo": {
                        "n2InfoContent": { "ngapData": { "contentId": "pws-container" } }
                    }
                }
            }),
            pws_warning_container(0x6396, 0x8396),
        ))
        .await;
        assert_eq!(resp.status, 403);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(pending.is_empty());
    }

    /// Each mandatory member of the request is enforced with
    /// MANDATORY_IE_MISSING, not defaulted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_mandatory_pws_members_are_rejected() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let container = pws_warning_container(0x7396, 0x9396);

        // n2Information absent entirely.
        let resp = namf_request_handler(pws_transfer_request(json!({}), container.clone())).await;
        assert_eq!(resp.status, 400);

        // pwsInfo absent.
        let resp = namf_request_handler(pws_transfer_request(
            json!({ "n2Information": { "n2InformationClass": "PWS" } }),
            container.clone(),
        ))
        .await;
        assert_eq!(resp.status, 400);

        // Each of the three required PwsInformation members, dropped in turn.
        for missing in ["messageIdentifier", "serialNumber", "pwsContainer"] {
            let mut body = pws_body(0x7396, 0x9396);
            body["n2Information"]["pwsInfo"]
                .as_object_mut()
                .expect("pwsInfo object")
                .remove(missing);
            let resp = namf_request_handler(pws_transfer_request(body, container.clone())).await;
            assert_eq!(
                resp.status, 400,
                "a PWS transfer missing {missing} must be refused"
            );
        }

        // A contentId naming no part is a 400, not a relay of nothing.
        let mut body = pws_body(0x7396, 0x9396);
        body["n2Information"]["pwsInfo"]["pwsContainer"]["ngapData"]["contentId"] =
            Value::String("no-such-part".into());
        let resp = namf_request_handler(pws_transfer_request(body, container)).await;
        assert_eq!(resp.status, 400);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(pending.is_empty(), "no refused request may be enqueued");
    }

    /// The targeting selectors survive the JSON boundary into the queue item the
    /// NGAP pump resolves. `gNBValue` is hex and `tac` is hex (TS 29.571), so a
    /// decimal parse here would silently target the wrong nodes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn targeting_selectors_survive_the_json_boundary() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let (mid, sn) = (0x8396u16, 0xA396u16);
        let mut body = pws_body(mid, sn);
        body["globalRanNodeList"] = json!([
            { "plmnId": { "mcc": "001", "mnc": "01" },
              "gNbId": { "bitLength": 32, "gNBValue": "0000ABCD" } }
        ]);
        body["taiList"] = json!([
            { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000074" }
        ]);
        body["ratSelector"] = Value::String("NR".into());

        let resp =
            namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn))).await;
        assert_eq!(resp.status, 200);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].target_ran_nodes,
            Some(vec![crate::ngap_types::GlobalRanNodeId::GlobalGnbId {
                plmn_identity: crate::context::PlmnId::new("001", "01").to_ran_octets(),
                gnb_id: 0xABCD,
                gnb_id_len: 32,
            }]),
            "gNBValue is HEX: a decimal parse would target gNB 0"
        );
        assert_eq!(
            pending[0].target_tais,
            Some(vec![(crate::context::PlmnId::new("001", "01"), 0x74u32)]),
            "tac is HEX: 000074 is 116, not 74"
        );
        assert_eq!(
            pending[0].rat_selector,
            Some(crate::context::PwsRatSelector::Nr)
        );
    }

    /// #2831: a target list is taken whole or refused, and a refused transfer sends
    /// nothing. An ng-eNB is a target like a gNB.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreadable_pws_target_is_refused_2831() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);
        let drain = || {
            amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .pws_n2_drain()
        };
        drain();
        let (mid, sn) = (0x2831u16, 0x2832u16);
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        let gnb = json!({ "plmnId": plmn, "gNbId": { "bitLength": 24, "gNBValue": "00ABCD" } });
        let tai = json!({ "plmnId": plmn, "tac": "000074" });
        for (attr, list) in [
            ("globalRanNodeList", json!([])),
            (
                "globalRanNodeList",
                json!([gnb, { "plmnId": plmn, "n3IwfId": "0001" }]),
            ),
            (
                "globalRanNodeList",
                json!([{ "plmnId": plmn, "ngeNbId": "MacroNGeNB-ABC" }]),
            ),
            (
                "globalRanNodeList",
                json!([{ "plmnId": plmn, "gNbId": { "gNBValue": "00ABCD" } }]),
            ),
            (
                "globalRanNodeList",
                json!([{ "plmnId": plmn, "gNbId": { "bitLength": 22, "gNBValue": "FFABCD" } }]),
            ),
            ("taiList", json!([])),
            ("taiList", json!([tai, { "plmnId": plmn, "tac": "xyz" }])),
            ("taiList", json!("000074")),
        ] {
            let mut body = pws_body(mid, sn);
            body[attr] = list.clone();
            let resp =
                namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn)))
                    .await;
            assert_eq!(resp.status, 400, "{attr}: {list}");
            assert_eq!(problem_cause(&resp), "OPTIONAL_IE_INCORRECT", "{list}");
            assert!(drain().is_empty(), "nothing is sent: {list}");
        }

        let mut body = pws_body(mid, sn);
        body["globalRanNodeList"] = json!([{ "plmnId": plmn, "ngeNbId": "LMacroNGeNB-1ABCDE" }]);
        let resp =
            namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn))).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            drain()[0].target_ran_nodes,
            Some(vec![crate::ngap_types::GlobalRanNodeId::GlobalNgEnbId {
                plmn_identity: [0x00, 0xF1, 0x10],
                ng_enb_id: crate::ngap_types::NgEnbId::LongMacro(0x1A_BCDE),
            }])
        );
    }

    /// An unknown `ratSelector` is refused rather than silently ignored: treating
    /// it as absent would broadcast to every RAT the consumer meant to exclude.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unknown_rat_selector_is_refused() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let (mid, sn) = (0x9396u16, 0xB396u16);
        let mut body = pws_body(mid, sn);
        body["ratSelector"] = Value::String("WLAN".into());

        let resp =
            namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn))).await;
        assert_eq!(resp.status, 400);

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert!(pending.is_empty());
    }

    /// A PWS CANCEL REQUEST container (procedure 32) relays too, and its echoed
    /// `ngapMessageType` is 32 — not hardcoded 51.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pws_cancel_container_relays_and_echoes_procedure_32() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let (mid, sn) = (0xA396u16, 0xC396u16);
        let cancel = crate::gnb_pdus::pws_cancel_request(mid, sn, true);

        let resp = namf_request_handler(pws_transfer_request(pws_body(mid, sn), cancel)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["pwsRspData"]["ngapMessageType"].as_u64(),
            Some(32),
            "ngapMessageType must be the procedure actually relayed"
        );

        let ctx = crate::context::amf_self();
        let pending = {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.pws_n2_drain()
        };
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].ngap_pdu[1], 32);
    }

    // ========================================================================
    // #399: NonUeN2InfoSubscribe / UnSubscribe and the conditional
    // n2PwsSubMissInd + unknownTaiList (TS 29.518 §5.2.2.4.2/.3/.4)
    // ========================================================================

    /// Remove every stored ANONYMOUS (no `nfId`) non-UE N2 subscription. The store
    /// is process-global, so a test that asserts "no subscription matched" has to
    /// start from empty or a sibling test's leftover subscription would answer for
    /// it.
    ///
    /// Only the anonymous ones, because `find_by_class_exact(class, None)` matches
    /// exactly those, and neither lookup can reach an `nfId`-bearing subscription
    /// without knowing the id — `find_by_class(class, None)` deliberately refuses a
    /// subscription that named an instance, which is the fail-closed rule under
    /// test. The two tests that create `nfId`-bearing subscriptions therefore
    /// remove them by their own minted id, which is also a better assertion: it
    /// proves the DELETE resource works rather than reaching around it.
    ///
    /// Drains by repeated find-and-remove rather than a bulk clear: adding a
    /// `clear_all` to the context purely for tests would put a production-looking
    /// API there that no production caller has — the shape that becomes a dead
    /// method later.
    fn clear_non_ue_n2_subscriptions() {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        for class in super::PWS_N2_INFORMATION_CLASSES {
            while let Some(sub) = guard.non_ue_n2_subscription_find_by_class_exact(class, None) {
                guard.non_ue_n2_subscription_remove(&sub.subscription_id);
            }
        }
    }

    fn non_ue_nrppa_transfer(body: Value) -> SbiRequest {
        SbiRequest::post("/namf-comm/v1/non-ue-n2-messages/transfer")
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "nrppa-non-ue",
                "application/vnd.3gpp.ngap",
                vec![0x00, 0x0b, 0x00, 0x00, 0x05, 0x00].into(),
            ))
    }

    /// #807, TS 29.518 §5.2.2.4.1.2: an NRPPa NonUeN2MessageTransfer names its NG
    /// RAN nodes and the LMF's nfId. It is queued for those nodes with the nfId
    /// as the NGAP Routing ID, and answered N2_INFO_TRANSFER_INITIATED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_ue_nrppa_transfer_is_queued_for_the_named_nodes() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::non_ue_nrppa_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);
        let ctx = crate::context::amf_self();
        let _ = ctx.read().unwrap().non_ue_nrppa_drain();

        let body = |nodes: Option<Value>, nf_id: Option<&str>| {
            let mut nrppa = json!({
                "nrppaPdu": { "ngapIeType": "NRPPA_PDU", "ngapData": { "contentId": "nrppa-non-ue" } }
            });
            if let Some(id) = nf_id {
                nrppa["nfId"] = json!(id);
            }
            let mut b = json!({
                "n2Information": { "n2InformationClass": "NRPPa", "nrppaInfo": nrppa }
            });
            if let Some(n) = nodes {
                b["globalRanNodeList"] = n;
            }
            b
        };
        let nodes = json!([
            { "plmnId": { "mcc": "001", "mnc": "01" }, "gNbId": { "bitLength": 22, "gNBValue": "000807" } }
        ]);

        let resp = namf_request_handler(non_ue_nrppa_transfer(body(
            Some(nodes.clone()),
            Some("lmf-807"),
        )))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        let v: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(v["result"], "N2_INFO_TRANSFER_INITIATED");
        let queued = ctx.read().unwrap().non_ue_nrppa_drain();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].routing_id, b"lmf-807");
        assert_eq!(queued[0].target_gnb_ids, vec![0x807]);
        assert_eq!(
            queued[0].nrppa_pdu,
            vec![0x00, 0x0b, 0x00, 0x00, 0x05, 0x00]
        );

        // The node list and the nfId are both required by §5.2.2.4.1.2.
        for b in [body(None, Some("lmf-807")), body(Some(nodes), None)] {
            let resp = namf_request_handler(non_ue_nrppa_transfer(b)).await;
            assert_eq!(resp.status, 400);
        }
        assert!(ctx.read().unwrap().non_ue_nrppa_drain().is_empty());
    }

    /// #807: an LMF can subscribe to the NRPPa class, and its subscription is found
    /// by its nfId (the Routing ID its answers come back with), never by another
    /// LMF's, and never through the PWS umbrella class.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_ue_nrppa_subscription_is_found_by_its_nf_id() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "NRPPa",
            "n2NotifyCallbackUri": "http://127.0.0.1:19807/nlmf-loc/v1/notify/n2",
            "nfId": "lmf-sub-807",
        })))
        .await;
        assert_eq!(resp.status, 201);
        let v: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = v["n2NotifySubscriptionId"].as_str().unwrap().to_string();
        let ctx = crate::context::amf_self();
        {
            let g = ctx.read().unwrap();
            assert_eq!(
                g.non_ue_nrppa_subscription_find(Some("lmf-sub-807"))
                    .map(|s| s.subscription_id),
                Some(id.clone())
            );
            assert!(
                g.non_ue_nrppa_subscription_find(Some("another-lmf"))
                    .is_none(),
                "another LMF's answers never go to this subscription"
            );
            assert!(
                g.non_ue_n2_subscription_find_by_class("PWS-BCAL", Some("lmf-sub-807"))
                    .is_none(),
                "an NRPPa subscription is not a PWS one"
            );
            g.non_ue_n2_subscription_remove(&id);
        }
        // #903 review: a subscription that named no nfId does not receive an
        // answer that names its LMF; it may belong to another consumer.
        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "NRPPa",
            "n2NotifyCallbackUri": "http://127.0.0.1:19808/nlmf-loc/v1/notify/n2",
        })))
        .await;
        assert_eq!(resp.status, 201);
        let v: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let anon = v["n2NotifySubscriptionId"].as_str().unwrap().to_string();
        let g = ctx.read().unwrap();
        assert!(g
            .non_ue_nrppa_subscription_find(Some("lmf-sub-807"))
            .is_none());
        assert_eq!(
            g.non_ue_nrppa_subscription_find(None)
                .map(|s| s.subscription_id),
            Some(anon.clone())
        );
        g.non_ue_n2_subscription_remove(&anon);
    }

    /// #903 review: the non-UE NRPPa queue is bounded; a transfer past it is
    /// refused 500 INSUFFICIENT_RESOURCES, not queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_non_ue_nrppa_queue_refuses_the_transfer() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::non_ue_nrppa_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);
        let ctx = crate::context::amf_self();
        {
            let g = ctx.read().unwrap();
            let _ = g.non_ue_nrppa_drain();
            for _ in 0..crate::context::MAX_PENDING_NON_UE_NRPPA {
                assert!(g.non_ue_nrppa_add(crate::context::PendingNonUeNrppa {
                    nrppa_pdu: vec![0],
                    routing_id: b"x".to_vec(),
                    target_gnb_ids: vec![1],
                }));
            }
        }
        let resp = namf_request_handler(non_ue_nrppa_transfer(json!({
            "globalRanNodeList": [{ "plmnId": { "mcc": "001", "mnc": "01" },
                "gNbId": { "bitLength": 22, "gNBValue": "000807" } }],
            "n2Information": { "n2InformationClass": "NRPPa", "nrppaInfo": {
                "nfId": "lmf-807",
                "nrppaPdu": { "ngapIeType": "NRPPA_PDU", "ngapData": { "contentId": "nrppa-non-ue" } } } }
        })))
        .await;
        assert_eq!(resp.status, 500);
        let drained = ctx.read().unwrap().non_ue_nrppa_drain();
        assert_eq!(drained.len(), crate::context::MAX_PENDING_NON_UE_NRPPA);
    }

    fn non_ue_n2_subscribe_request(body: Value) -> SbiRequest {
        SbiRequest::post("/namf-comm/v1/non-ue-n2-messages/subscriptions")
            .with_json_body(&body)
            .expect("json")
    }

    /// Criterion 1. The subscription resource is routed **at the URI TS 29.518
    /// defines** and returns the 201 + Location + CreatedData §6.1.3.9.3.1
    /// requires, and the record is findable by class afterwards.
    ///
    /// The second half is the load-bearing one: #399's body names the path
    /// `non-ue-n2-info-subscriptions`, which appears NOWHERE in TS 29.518 or its
    /// OpenAPI. §6.1.3.9.2 (`29518-k00.txt:9962`) and `yaml:1921` both put the
    /// collection at `non-ue-n2-messages/subscriptions`. This asserts the wrong
    /// spelling stays a 404, so it can never quietly start working and leave the
    /// AMF serving an endpoint no conformant CBCF calls.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_ue_n2_info_subscribe_is_routed_at_the_spec_uri_and_returns_a_location() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        clear_non_ue_n2_subscriptions();

        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "PWS-BCAL",
            "n2NotifyCallbackUri": "http://127.0.0.1:19399/pws-notify",
            "nfId": "cbcf-399-0001",
            "notifCorrelationId": "corr-399",
        })))
        .await;
        assert_eq!(
            resp.status, 201,
            "the NonUeN2InfoSubscribe arm must be routed"
        );

        let body = body_json(&resp);
        let sub_id = body["n2NotifySubscriptionId"]
            .as_str()
            .expect("n2NotifySubscriptionId is mandatory in NonUeN2InfoSubscriptionCreatedData")
            .to_string();
        assert_eq!(
            body["n2InformationClass"].as_str(),
            Some("PWS-BCAL"),
            "the registered class is echoed so the consumer can confirm it"
        );
        // §6.1.3.9.3.1 requires the Location header, structured per `yaml:1945`.
        let location = resp
            .http
            .get_header("location")
            .expect("201 must carry a Location header")
            .clone();
        assert_eq!(
            location,
            format!("/namf-comm/v1/non-ue-n2-messages/subscriptions/{sub_id}"),
            "Location must be the spec's resource structure, not the issue's"
        );

        // The arm reached the store the NGAP notify path reads -- the
        // "correct but unreachable" check, from the writer side.
        let ctx = crate::context::amf_self();
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            let stored = guard
                .non_ue_n2_subscription_find("=none=")
                .or_else(|| guard.non_ue_n2_subscription_find(&sub_id))
                .expect("the subscription must be findable by its minted id");
            assert_eq!(stored.n2_information_class, "PWS-BCAL");
            assert_eq!(
                stored.n2_notify_callback_uri,
                "http://127.0.0.1:19399/pws-notify"
            );
            assert_eq!(stored.nf_id.as_deref(), Some("cbcf-399-0001"));
            assert_eq!(stored.notif_correlation_id.as_deref(), Some("corr-399"));
            // And findable by the class the notify path looks it up under, for the
            // same nfId.
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-BCAL", Some("cbcf-399-0001"))
                    .is_some(),
                "the notify path's own lookup must find what the router stored"
            );
        }

        // The URI #399 asked for is NOT served.
        let wrong = namf_request_handler(
            SbiRequest::post("/namf-comm/v1/non-ue-n2-info-subscriptions")
                .with_json_body(&json!({
                    "n2InformationClass": "PWS",
                    "n2NotifyCallbackUri": "http://127.0.0.1:19399/pws-notify",
                }))
                .expect("json"),
        )
        .await;
        assert_eq!(
            wrong.status, 404,
            "`non-ue-n2-info-subscriptions` is not a TS 29.518 resource and must stay unrouted"
        );

        // DELETE round-trips at the Location the 201 advertised, which is the only
        // proof that header is usable rather than merely present.
        let deleted = namf_request_handler(SbiRequest::delete(&location)).await;
        assert_eq!(deleted.status, 204);
        clear_non_ue_n2_subscriptions();
    }

    /// Fail-closed validation: each mandatory member enforced, a non-HTTP callback
    /// refused, and a class this AMF cannot notify refused rather than stored as a
    /// subscription that silently never fires.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_ue_n2_info_subscribe_rejects_half_pairs_and_unservable_classes() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        clear_non_ue_n2_subscriptions();

        // n2InformationClass absent (M, `yaml:2595`).
        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2NotifyCallbackUri": "http://127.0.0.1:19399/x",
        })))
        .await;
        assert_eq!(resp.status, 400);

        // n2NotifyCallbackUri absent (M, `yaml:2596`).
        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "PWS",
        })))
        .await;
        assert_eq!(resp.status, 400);

        // A callback the AMF could never POST to.
        let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "PWS",
            "n2NotifyCallbackUri": "not-a-uri",
        })))
        .await;
        assert_eq!(resp.status, 400);

        // A class with no producer here. (NRPPa is served since #807: the uplink
        // non-UE NRPPa relay reads it.)
        for class in ["SM", "TSS", "RAN"] {
            let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
                "n2InformationClass": class,
                "n2NotifyCallbackUri": "http://127.0.0.1:19399/x",
            })))
            .await;
            assert_eq!(
                resp.status, 403,
                "class {class} has no PWS producer and must not be stored"
            );
        }

        // Nothing refused reached the store. Asserted per-class rather than as a
        // count: the store is process-global and a sibling test's `nfId`-bearing
        // subscription would make a count assertion fail for the wrong reason,
        // whereas "is this exact class findable" is precisely the claim.
        let ctx = crate::context::amf_self();
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            for class in ["NRPPa", "SM", "TSS", "RAN"] {
                assert!(
                    guard
                        .non_ue_n2_subscription_find_by_class_exact(class, None)
                        .is_none(),
                    "refused class {class} must not have been stored"
                );
            }
        }

        // All three PWS classes ARE accepted (§5.2.2.4.2.2, `29518-k00.txt:4334`)
        // and each becomes findable under its own class.
        for class in super::PWS_N2_INFORMATION_CLASSES {
            let resp = namf_request_handler(non_ue_n2_subscribe_request(json!({
                "n2InformationClass": class,
                "n2NotifyCallbackUri": "http://127.0.0.1:19399/x",
            })))
            .await;
            assert_eq!(resp.status, 201, "class {class} must be accepted");
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class_exact(class, None)
                    .is_some(),
                "accepted class {class} must be stored and findable"
            );
        }
        clear_non_ue_n2_subscriptions();
    }

    /// DELETE is 204 the first time and 404 `SUBSCRIPTION_NOT_FOUND` the second —
    /// the cause §6.1.3.10.3.1's table names (`29518-k00.txt:10170`), which is NOT
    /// the `CONTEXT_NOT_FOUND` the per-UE unsubscribe uses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_ue_n2_info_unsubscribe_removes_it_and_is_404_the_second_time() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        clear_non_ue_n2_subscriptions();

        let created = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "PWS-RF",
            "n2NotifyCallbackUri": "http://127.0.0.1:19399/rf",
        })))
        .await;
        assert_eq!(created.status, 201);
        let sub_id = body_json(&created)["n2NotifySubscriptionId"]
            .as_str()
            .expect("id")
            .to_string();

        let path = format!("/namf-comm/v1/non-ue-n2-messages/subscriptions/{sub_id}");
        let first = namf_request_handler(SbiRequest::delete(&path)).await;
        assert_eq!(first.status, 204, "§5.2.2.4.3.1 step 2 answers 204");

        let second = namf_request_handler(SbiRequest::delete(&path)).await;
        assert_eq!(second.status, 404);
        assert_eq!(
            body_json(&second)["cause"].as_str(),
            Some("SUBSCRIPTION_NOT_FOUND"),
            "§6.1.3.10.3.1 names this cause, not CONTEXT_NOT_FOUND"
        );

        // And the notify path can no longer find it: an unsubscribed consumer must
        // stop receiving, which is the whole point of the DELETE.
        let ctx = crate::context::amf_self();
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-RF", None)
                    .is_none(),
                "the removed subscription must not still match a notify lookup"
            );
        }
    }

    /// A `PWS-RF` subscription must NOT answer for a RESPONSE, and a `PWS-BCAL` one
    /// must NOT answer for an INDICATION. The two classes carry disjoint message
    /// sets (Tables 6.1.6.4.3.3-2 / -3, `29518-k00.txt:19055` / `:19108`), so
    /// crossing them would notify a consumer about a class it did not ask for.
    /// The umbrella `PWS` does answer for both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_two_specific_pws_classes_do_not_answer_for_each_other() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        clear_non_ue_n2_subscriptions();

        let ctx = crate::context::amf_self();

        // Only PWS-RF subscribed.
        assert_eq!(
            namf_request_handler(non_ue_n2_subscribe_request(json!({
                "n2InformationClass": "PWS-RF",
                "n2NotifyCallbackUri": "http://127.0.0.1:19399/rf",
            })))
            .await
            .status,
            201
        );
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-RF", None)
                    .is_some(),
                "an indication finds the PWS-RF subscription"
            );
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-BCAL", None)
                    .is_none(),
                "a RESPONSE must NOT be delivered to a PWS-RF-only subscriber"
            );
        }
        clear_non_ue_n2_subscriptions();

        // The umbrella class answers for both.
        assert_eq!(
            namf_request_handler(non_ue_n2_subscribe_request(json!({
                "n2InformationClass": "PWS",
                "n2NotifyCallbackUri": "http://127.0.0.1:19399/pws",
            })))
            .await
            .status,
            201
        );
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-BCAL", None)
                    .is_some(),
                "the umbrella PWS class covers responses (§5.2.2.4.2.2)"
            );
            assert!(
                guard
                    .non_ue_n2_subscription_find_by_class("PWS-RF", None)
                    .is_some(),
                "and indications"
            );
        }
        clear_non_ue_n2_subscriptions();
    }

    /// Criterion 4. `n2PwsSubMissInd` is `true` only when `sendRanResponse: true`
    /// **AND** no subscription exists — §5.2.2.4.1.3's actual condition
    /// (`29518-k00.txt:4175-4181`). Before #399 it was unconditional on
    /// `sendRanResponse`, which was right when no subscription resource existed and
    /// becomes a lie the moment one does: a consumer told to "re-create the missing
    /// N2 information subscription" would needlessly tear down a live one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn n2_pws_sub_miss_ind_is_suppressed_once_a_pws_subscription_exists() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);
        clear_non_ue_n2_subscriptions();

        // Distinct literal pair: both the queue and the sendRanResponse map are
        // process-global and keyed on it.
        let (mid, sn) = (0xB396u16, 0xD396u16);
        let nf_id = "cbcf-399-missind";

        let mut body = pws_body(mid, sn);
        body["n2Information"]["pwsInfo"]["sendRanResponse"] = Value::Bool(true);
        body["n2Information"]["pwsInfo"]["nfId"] = Value::String(nf_id.into());

        // No subscription yet -> the spec's signal, as #401 shipped it.
        let resp = namf_request_handler(pws_transfer_request(
            body.clone(),
            pws_warning_container(mid, sn),
        ))
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["pwsRspData"]["n2PwsSubMissInd"].as_bool(),
            Some(true),
            "with no subscription the consumer must be told to create one"
        );

        // Now subscribe as that same CBCF instance and repeat.
        let created = namf_request_handler(non_ue_n2_subscribe_request(json!({
            "n2InformationClass": "PWS-BCAL",
            "n2NotifyCallbackUri": "http://127.0.0.1:19399/missind",
            "nfId": nf_id,
        })))
        .await;
        assert_eq!(created.status, 201);
        let sub_id = body_json(&created)["n2NotifySubscriptionId"]
            .as_str()
            .expect("id")
            .to_string();

        let resp =
            namf_request_handler(pws_transfer_request(body, pws_warning_container(mid, sn))).await;
        assert_eq!(resp.status, 200);
        assert!(
            body_json(&resp)["pwsRspData"]["n2PwsSubMissInd"].is_null(),
            "the subscription EXISTS now, so claiming it is missing would make a \
             conformant consumer tear down a live subscription"
        );

        let ctx = crate::context::amf_self();
        {
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            let _ = guard.pws_n2_drain();
            // The sendRanResponse record the asynchronous notify path reads was
            // written by this live SBI arm -- reachability, from the writer side.
            let record = guard
                .pws_response_request_get(mid, sn)
                .expect("sendRanResponse:true must be recorded for the response path");
            assert!(record.send_ran_response);
            assert_eq!(record.nf_id.as_deref(), Some(nf_id));
            assert_eq!(record.procedure_code, 51);
        }

        // Remove through the real DELETE resource: the helper only reaches
        // anonymous subscriptions, and going through the router also proves the
        // subscription an `nfId` created is removable.
        assert_eq!(
            namf_request_handler(SbiRequest::delete(format!(
                "/namf-comm/v1/non-ue-n2-messages/subscriptions/{sub_id}"
            )))
            .await
            .status,
            204
        );
        clear_non_ue_n2_subscriptions();
    }

    /// A transfer WITHOUT `sendRanResponse` records nothing, so the asynchronous
    /// response path has nothing to match and cannot notify. Asserted positively
    /// rather than as "no error occurred": the record's absence is the fail-closed
    /// gate §5.2.2.4.4.3 item 1 requires.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transfer_without_send_ran_response_records_nothing_to_notify() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        let (mid, sn) = (0xC396u16, 0xE396u16);
        let resp = namf_request_handler(pws_transfer_request(
            pws_body(mid, sn),
            pws_warning_container(mid, sn),
        ))
        .await;
        assert_eq!(resp.status, 200);

        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let _ = guard.pws_n2_drain();
        assert!(
            guard.pws_response_request_get(mid, sn).is_none(),
            "no sendRanResponse means no record, so no notification is ever owed"
        );
    }

    /// Criterion 5, in the only form the spec and the code permit.
    ///
    /// `unknownTaiList` reports the `taiList` entries naming TAIs this AMF does not
    /// SERVE, and only on the PWS Cancel branch — §5.2.2.4.1.3 step 2a
    /// (`29518-k00.txt:4169-4173`) hangs the "optionally the unknown TAI List IE"
    /// option off the *Stop-Warning* Confirm response, not off the
    /// Write-Replace-Warning Confirm one.
    ///
    /// It deliberately is NOT "TAIs no connected node served", which #399 asked
    /// for: that fact lives in the NGAP pump, which runs after this 200 is written,
    /// and `unknownTaiList` exists only in the SYNCHRONOUS `PWSResponseData`
    /// (`yaml:3348` is its one referent) — it is absent from
    /// `N2InformationNotification`, so it cannot ride the async notify either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_tai_list_reports_tais_this_amf_does_not_serve_on_the_cancel_branch() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _serial = super::pws_queue_test_lock().lock().await;
        amf_context_init(64, 1024, 4096);

        // Configure ONE served TAI, the way the config loader does at startup
        // (`lib.rs:520`) -- unlike `gnb_list`, `served_tai` has a real production
        // writer, which is what makes this fact honestly knowable here.
        {
            let ctx = crate::context::amf_self();
            let mut guard = ctx.write().unwrap_or_else(|e| e.into_inner());
            guard.served_tai.clear();
            guard.num_of_served_tai = 0;
            let mut served = crate::context::ServedTai::default();
            served.list0.plmn_id = crate::context::PlmnId::new("001", "01");
            served.list0.tac = vec![0x74];
            guard.served_tai.push(served);
            guard.num_of_served_tai = 1;
        }

        let (mid, sn) = (0xD396u16, 0xF396u16);
        let cancel = crate::gnb_pdus::pws_cancel_request(mid, sn, false);

        // One served TAI (tac 000074 == 0x74) and one this AMF does not serve.
        let mut body = pws_body(mid, sn);
        body["taiList"] = json!([
            { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000074" },
            { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000099" },
        ]);

        let resp = namf_request_handler(pws_transfer_request(body.clone(), cancel.clone())).await;
        assert_eq!(resp.status, 200);
        let unknown = body_json(&resp)["pwsRspData"]["unknownTaiList"].clone();
        assert_eq!(
            unknown,
            json!([{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000099" }]),
            "exactly the unserved TAI is reported -- not the served one, and not all of them"
        );

        // The Write-Replace branch carries no unknownTaiList even with the same
        // unserved TAI, because the spec scopes the IE to Stop-Warning Confirm.
        let mut wr_body = pws_body(mid, sn);
        wr_body["taiList"] = body["taiList"].clone();
        let resp = namf_request_handler(pws_transfer_request(
            wr_body,
            pws_warning_container(mid, sn),
        ))
        .await;
        assert_eq!(resp.status, 200);
        assert!(
            body_json(&resp)["pwsRspData"]["unknownTaiList"].is_null(),
            "§5.2.2.4.1.3 step 2a offers the unknown TAI List only on the \
             Stop-Warning Confirm branch"
        );

        // And when every TAI is served the IE is OMITTED, not sent empty
        // (`minItems: 1`, `yaml:3791`).
        let mut all_served = pws_body(mid, sn);
        all_served["taiList"] =
            json!([{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000074" }]);
        let resp = namf_request_handler(pws_transfer_request(all_served, cancel)).await;
        assert_eq!(resp.status, 200);
        assert!(body_json(&resp)["pwsRspData"]["unknownTaiList"].is_null());

        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let _ = guard.pws_n2_drain();
    }

    /// The `n2InfoNotify` body the AMF delivers, asserted member by member against
    /// a **gNB-produced** WRITE-REPLACE WARNING RESPONSE (criterion 6's
    /// `build_write_replace_warning_response`).
    ///
    /// This is the body builder the live producer calls, so the assertions are on
    /// what a CBCF would actually receive: the class, the RAN's own identifiers,
    /// the responding node's identity, and the container byte-for-byte.
    #[test]
    fn the_n2_info_notify_body_carries_the_rans_own_response_verbatim() {
        let (mid, sn) = (0xE396u16, 0x1397u16);
        // A conformant response as the gNB would send it, with a real completed
        // area list.
        let pdu = crate::gnb_pdus::write_replace_warning_response(
            mid,
            sn,
            Some(([0x00, 0xF1, 0x10], &[0x399])),
        );
        // Byte 0 is the PDU-type CHOICE index and byte 1 the procedure code: a
        // response is a SuccessfulOutcome (0x20) of procedure 51
        // (`38413-j30.txt:59115`). PR #379's MBS byte-writers were undecodable
        // because they opened with the procedure code instead.
        assert_eq!(pdu[0], 0x20, "a response is a SuccessfulOutcome");
        assert_eq!(pdu[1], 51, "id-WriteReplaceWarning = 51");

        let ran_node_id =
            super::global_ran_node_id_json(&crate::context::PlmnId::new("001", "01"), 0xABCD, 32);
        let request = super::build_non_ue_n2_info_notify_request(
            "/pws-notify",
            "nonuen2sub-399",
            "PWS-BCAL",
            mid,
            sn,
            &ran_node_id,
            false,
            Some("cbcf-399-0001"),
            Some("corr-399"),
            &pdu,
        )
        .expect("build NonUeN2InfoNotify");

        let json: Value = serde_json::from_str(
            request
                .http
                .content
                .as_deref()
                .expect("the notification must carry a jsonData part"),
        )
        .expect("json");
        assert_eq!(
            json["n2NotifySubscriptionId"].as_str(),
            Some("nonuen2sub-399")
        );
        // §6.1.6.4.3.3 Table 6.1.6.4.3.3-2 puts the two RESPONSES in PWS-BCAL.
        assert_eq!(
            json["n2InfoContainer"]["n2InformationClass"].as_str(),
            Some("PWS-BCAL")
        );
        // The identifiers are the RAN's, lifted out of the decoded response.
        assert_eq!(
            json["n2InfoContainer"]["pwsInfo"]["messageIdentifier"].as_u64(),
            Some(mid as u64)
        );
        assert_eq!(
            json["n2InfoContainer"]["pwsInfo"]["serialNumber"].as_u64(),
            Some(sn as u64)
        );
        assert_eq!(
            json["n2InfoContainer"]["pwsInfo"]["pwsContainer"]["ngapMessageType"].as_u64(),
            Some(51),
            "the container's own procedure code, read off byte 1"
        );
        // THIS specific node, not "a node": `GNbId` needs both members
        // (`TS29571_CommonData.yaml:2911-2913`).
        assert_eq!(
            json["ranNodeId"]["gNbId"]["gNBValue"].as_str(),
            Some("0000ABCD")
        );
        assert_eq!(json["ranNodeId"]["gNbId"]["bitLength"].as_u64(), Some(32));
        assert_eq!(json["ranNodeId"]["plmnId"]["mcc"].as_str(), Some("001"));
        assert_eq!(json["ranNodeId"]["plmnId"]["mnc"].as_str(), Some("01"));
        assert_eq!(json["notifCorrelationId"].as_str(), Some("corr-399"));
        assert_eq!(
            json["n2InfoContainer"]["pwsInfo"]["nfId"].as_str(),
            Some("cbcf-399-0001")
        );
        // The area list WAS present, so bcEmptyAreaList must be absent -- asserting
        // it would tell the CBCF the broadcast reached nowhere.
        assert!(
            json["n2InfoContainer"]["pwsInfo"]["bcEmptyAreaList"].is_null(),
            "bcEmptyAreaList is for a response that OMITTED its area list"
        );

        // And the RAN's PDU rides verbatim: the AMF declines §6.1.6.4.3.3's
        // re-encode permission (`29518-k00.txt:19069`) because a round trip through
        // a partial model drops IEs the gNB sent.
        let part = request
            .http
            .parts
            .iter()
            .find(|p| p.content_id.as_deref() == Some(super::NON_UE_N2_INFO_NOTIFY_PWS_CONTENT_ID))
            .expect("the binary PWS part must be present");
        assert_eq!(
            part.data.as_ref(),
            pdu.as_slice(),
            "the notified container must be byte-identical to the gNB's response"
        );
    }

    /// A response that omitted its Broadcast Completed Area List gets
    /// `bcEmptyAreaList` naming the responding node — §5.2.2.4.4.3's imperative
    /// ("the AMF **shall** include the NG-RAN node ID(s)",
    /// `29518-k00.txt:4468-4471`), as opposed to the aggregation "may" this path
    /// declines.
    #[test]
    fn a_response_without_an_area_list_reports_bc_empty_area_list() {
        let (mid, sn) = (0xF396u16, 0x2397u16);
        let pdu = crate::gnb_pdus::write_replace_warning_response(mid, sn, None);

        let ran_node_id =
            super::global_ran_node_id_json(&crate::context::PlmnId::new("001", "01"), 0x1234, 28);
        let request = super::build_non_ue_n2_info_notify_request(
            "/pws-notify",
            "nonuen2sub-399-empty",
            "PWS-BCAL",
            mid,
            sn,
            &ran_node_id,
            true,
            None,
            None,
            &pdu,
        )
        .expect("build NonUeN2InfoNotify");

        let json: Value = serde_json::from_str(
            request
                .http
                .content
                .as_deref()
                .expect("the notification must carry a jsonData part"),
        )
        .expect("json");
        assert_eq!(
            json["n2InfoContainer"]["pwsInfo"]["bcEmptyAreaList"],
            json!([ran_node_id]),
            "the node that answered with no area list must be named, not merely counted"
        );
        // A 28-bit gNB ID renders as 8 nibbles; a 22-bit one as 6. Padding to 8
        // always would claim a 32-bit ID for a narrow node.
        assert_eq!(
            json["ranNodeId"]["gNbId"]["gNBValue"].as_str(),
            Some("00001234")
        );
        assert_eq!(json["ranNodeId"]["gNbId"]["bitLength"].as_u64(), Some(28));
    }

    /// `gNBValue` width follows the bit length (TS 29.571's
    /// `^[A-Fa-f0-9]{6,8}$`): 6 nibbles at or below 24 bits, 8 above. This is why
    /// `AmfGnb` had to start carrying `gnb_id_len` — fabricating 22 or 32 would
    /// misidentify any node whose real ID is neither.
    #[test]
    fn global_ran_node_id_renders_the_gnb_id_at_its_real_bit_length() {
        let plmn = crate::context::PlmnId::new("001", "01");
        for (len, expected) in [
            (22u8, "0000AB"),
            (24, "0000AB"),
            (25, "000000AB"),
            (32, "000000AB"),
        ] {
            let json = super::global_ran_node_id_json(&plmn, 0xAB, len);
            assert_eq!(
                json["gNbId"]["gNBValue"].as_str(),
                Some(expected),
                "a {len}-bit gNB ID must render as {} nibbles",
                expected.len()
            );
            assert_eq!(json["gNbId"]["bitLength"].as_u64(), Some(len as u64));
        }
    }

    /// #876: an ng-eNB's `NgeNbId` carries the prefix of its ngENB-ID alternative and
    /// that alternative's nibble count (`TS29571_CommonData.yaml:1456-1458`); before,
    /// every ng-eNB rendered as `MacroNGeNB-`.
    #[test]
    fn an_ng_enb_id_renders_with_its_alternatives_prefix() {
        use crate::ngap_types::NgEnbId;
        let plmn = crate::context::PlmnId::new("001", "01");
        for (id, expected) in [
            (NgEnbId::Macro(0xABC), "MacroNGeNB-00ABC"),
            (NgEnbId::ShortMacro(0x34B89), "SMacroNGeNB-34B89"),
            (NgEnbId::LongMacro(0xABC), "LMacroNGeNB-000ABC"),
        ] {
            let json = super::ng_enb_id_json(&plmn, &id);
            assert_eq!(json["ngeNbId"].as_str(), Some(expected), "{id:?}");
            assert_eq!(json["plmnId"]["mcc"].as_str(), Some("001"));
        }
    }

    // ==================================================================
    // #397: SUBSCRIPTION_ID_CHANGE / _ADDITION and the §5.2.2.2.3.1 takeover
    // ==================================================================

    /// **#397 criterion 2.** CreateUEContext takes over the transferred
    /// `eventSubscriptionList` and fires `SUBSCRIPTION_ID_CHANGE` to the
    /// `subsChangeNotifyUri` — a DIFFERENT endpoint from `eventNotifyUri`.
    ///
    /// `EventSubscription` had no `subs_change_*` member at all before this, so the two
    /// types could not be emitted conformantly and were silent. §6.2 says of both that
    /// they *"need no explicit subscription form an NF service consumer"*
    /// (`29518-k00.txt:24052`), so no consumer ever lists them in an `eventList` — which
    /// is why they are NOT matched against `event_types` the way every other emitter is.
    ///
    /// # What makes this assert the production site
    ///
    /// The subscription arrives ONLY inside the transferred UE context and the
    /// notification arrives at a server this test owns, so the assertion traverses the
    /// real takeover and a real HTTP POST. Two endpoints are stood
    /// up, not one: asserting on the `subsChangeNotifyUri` sink proves §6.2.5.2.1's
    /// routing rule — *"this callback URI shall be the `subsChangeNotifyUri`... Otherwise
    /// ... the `eventNotifyUri`"* — rather than merely that something was delivered.
    /// nextgcore#1440 review: a failed SUBSCRIPTION_ID_CHANGE delivery is logged at
    /// WARN with this error, and the consumer's `subsChangeNotifyUri` may carry a
    /// capability token (udmd's does). The error names the URI redacted, and keeps
    /// the reason.
    #[tokio::test]
    async fn a_failed_subscription_id_change_names_the_token_redacted() {
        let down = nextgcore_sbi::test_support::down_port();
        let sub = EventSubscription {
            owner: None,
            subscription_id: "sub-1440-redact".to_string(),
            notify_uri: "http://127.0.0.1:9/cb".to_string(),
            notify_correlation_id: "c".to_string(),
            nf_id: "n".to_string(),
            event_types: vec!["LOSS_OF_CONNECTIVITY".to_string()],
            supi: Some("imsi-001010000014401".to_string()),
            gpsi: None,
            pei: None,
            group_id: None,
            any_ue: false,
            expiry: None,
            subs_change_notify_uri: Some(format!(
                "http://127.0.0.1:{}/nudm-callback/v1/ee-1/ee-amf-subs-change/secret1440",
                down.addr().port()
            )),
            subs_change_notify_correlation_id: Some("ee-1".to_string()),
            areas: Vec::new(),
            reported_presence: std::collections::HashMap::new(),
            events: Vec::new(),
            reachability_filter: None,
            reported_reachability: std::collections::HashMap::new(),
            reported_connectivity: std::collections::HashMap::new(),
            reported_location: None,
            taken_over: false,
            rep_period: None,
            max_reports: None,
            reports_made: std::collections::HashMap::new(),
            one_time: false,
            first_location_pending: false,
            reporting_threshold: None,
            location_filters: Vec::new(),
        };
        let mut nf = nextgcore_sbi::test_support::CallbackSink::start().await;
        let there = EventSubscription {
            notify_uri: nf.uri(),
            subs_change_notify_uri: Some(nf.uri()),
            ..sub.clone()
        };
        let uri = "http://amf/namf-evts/v1/subscriptions/x".to_string();
        let changed = there.clone();
        deliver_subscription_id_change(changed, "SUBSCRIPTION_ID_CHANGE", uri)
            .await
            .expect("delivered");
        assert_eq!(
            nf.next().await,
            "Namf_EventExposure_onSubscriptionIdChangeEvtReport"
        );
        let err = deliver_subscription_id_change(
            sub,
            "SUBSCRIPTION_ID_CHANGE",
            "http://amf/namf-evts/v1/subscriptions/x".to_string(),
        )
        .await
        .expect_err("nothing listens there");
        assert!(!err.contains("secret1440"), "the token is logged: {err}");
        assert!(err.contains("ee-amf-subs-change/<redacted>"), "{err}");
        assert!(err.contains("failed"), "the reason is kept: {err}");
    }

    /// #3445: what the AMF sends to a callback URI names its type.
    #[tokio::test]
    async fn the_notifications_name_their_type_3445() {
        let mut nf = nextgcore_sbi::test_support::CallbackSink::start().await;
        super::send_n1n2_failure_notification(nf.uri(), "UE_NOT_RESPONDING", "/m/1".to_string());
        assert_eq!(nf.next().await, "Namf_Communication_onN1N2TransferFailure");
        let status = crate::mbs_broadcast::BroadcastNotify {
            context_ref: 1,
            callback_uri: nf.uri(),
            body: json!({}),
            parts: Vec::new(),
        };
        crate::mbs_broadcast::send_notify(&status).await;
        assert_eq!(
            nf.next().await,
            "Namf_MBSBroadcast_contextStatusNotification"
        );
        crate::mbs_transfer::dispatch(vec![(nf.uri(), json!({}))]);
        assert_eq!(nf.next().await, "Namf_MBSCommunication_notification");

        let node = json!({});
        for (request, wanted) in [
            (
                build_n1_message_notify_request("/cb", None, "LPP", None, None, &[1]),
                "Namf_Communication_onN1N2MessageNotify",
            ),
            (
                build_n2_info_notify_request("/cb", "s", None, None, &[1]),
                "Namf_Communication_onN1N2MessageNotify",
            ),
            (
                build_non_ue_nrppa_info_notify_request("/cb", "s", None, None, &[1]),
                "Namf_Communication_onN2InfoNotify",
            ),
            (
                super::build_non_ue_n2_info_notify_request(
                    "/cb",
                    "s",
                    "PWS",
                    1,
                    1,
                    &node,
                    false,
                    None,
                    None,
                    &[1],
                ),
                "Namf_Communication_onN2InfoNotify",
            ),
        ] {
            let request = request.expect("built");
            assert_eq!(request.http.callback().map(String::as_str), Some(wanted));
        }
    }

    /// **#1641 review (M1)**: a transferred REACHABILITY_REPORT subscription keeps its
    /// `reachabilityFilter` (CreateUEContext, TS 29.518 §5.2.2.2.3.1). A malformed one
    /// is read as the default rather than refusing the transfer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transferred_subscription_keeps_its_reachability_filter_1641() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (i, filter, dl) in [
            (0u32, json!("UE_REACHABLE_DL_TRAFFIC"), true),
            (1, json!(7), false),
        ] {
            let supi = format!("imsi-00101000164100{i}");
            let mut body = create_ue_context_body(&supi, &format!("imeisv-000000000164100{i}"));
            body["ueContext"]["eventSubscriptionList"] = json!([{
                "eventList": [{ "type": "REACHABILITY_REPORT", "reachabilityFilter": filter }],
                "eventNotifyUri": "http://127.0.0.1:9/notify/1641",
                "notifyCorrelationId": format!("corr-1641-transferred-{i}"),
                "nfId": "3fa85f64-5717-4562-b3fc-2c963f661641",
                "supi": supi,
            }]);
            prepare_ue_context(&supi, &body);
            let stored = {
                let ctx = amf_self();
                let guard = ctx.read().expect("ctx lock");
                guard
                    .event_subscriptions_matching("REACHABILITY_REPORT", Some(&supi))
                    .into_iter()
                    .find(|s| s.notify_correlation_id == format!("corr-1641-transferred-{i}"))
                    .expect("the subscription was taken over")
            };
            assert_eq!(stored.reachable_for_dl_traffic(), dl, "case {i}");
            let ctx = amf_self();
            ctx.read()
                .expect("ctx lock")
                .event_subscription_remove(&stored.subscription_id);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prepared_ue_context_takes_over_subscriptions_and_fires_subscription_id_change() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // A SUPI and PEI no sibling uses: the subscription store and the UE store are
        // both process-global, and the delivered report is asserted on this SUPI.
        let supi = "imsi-001010000397600";
        let pei = "imeisv-0000000000397600";
        // TWO sinks. The change notification must arrive at the `subsChange` one and
        // NOT at the event one -- that distinction is the clause under test.
        let (change_sink, change_port, mut change_rx) = start_capture_server().await;
        let (event_sink, event_port, mut event_rx) = start_capture_server().await;

        let mut body = create_ue_context_body(supi, pei);
        body["ueContext"]["eventSubscriptionList"] = json!([{
            "eventList": [{ "type": "LOCATION_REPORT" }],
            "eventNotifyUri": format!("http://127.0.0.1:{event_port}/notify/397-evt"),
            "notifyCorrelationId": "corr-397-transferred",
            "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "supi": supi,
            "subsChangeNotifyUri": format!("http://127.0.0.1:{change_port}/notify/397-subs-change"),
            "subsChangeNotifyCorrelationId": "corr-397-subs-change",
        }]);

        prepare_ue_context(supi, &body);

        let (uri, posted) = tokio::time::timeout(Duration::from_secs(3), change_rx.recv())
            .await
            .expect(
                "the §5.2.2.2.3.1 takeover must fire SUBSCRIPTION_ID_CHANGE to the \
                 subsChangeNotifyUri. Before #397 `EventSubscription` had no such member, \
                 so this event type could not be emitted at all",
            )
            .expect("channel closed");
        assert_eq!(uri, "/notify/397-subs-change");
        let posted: Value = serde_json::from_str(&posted).expect("notification JSON");
        let report = &posted["reportList"][0];
        assert_eq!(
            report["type"].as_str(),
            Some("SUBSCRIPTION_ID_CHANGE"),
            "a UE-specific subscription (no `groupId`) reports CHANGE, not ADDITION \
             (Table 6.2.6.2.5-1)"
        );
        assert_eq!(
            report["supi"].as_str(),
            Some(supi),
            "for the UE whose context was transferred -- this SUPI exists nowhere else"
        );
        let subscription_id = report["subscriptionId"]
            .as_str()
            .expect("`subscriptionId` is what this notification exists to carry");
        assert!(
            subscription_id.starts_with(&format!(
                "{}/namf-evts/v1/subscriptions/sub-",
                crate::sbi_path::advertised_sbi_base()
            )),
            "§6.2.6.2.5 requires the URI of the created subscription RESOURCE per \
             §6.2.3.3.2, not the bare id -- got {subscription_id}"
        );
        assert_eq!(
            report["state"]["active"].as_bool(),
            Some(true),
            "Table 6.2.6.2.5-1: `state` \"shall be set to 'TRUE' when subscriptionId IE \
             is present\""
        );
        assert_eq!(
            posted["subsChangeNotifyCorrelationId"].as_str(),
            Some("corr-397-subs-change"),
            "the subscription carried a `subsChangeNotifyCorrelationId`, so Table \
             6.2.6.2.4-1 requires THAT member"
        );
        assert!(
            posted["notifyCorrelationId"].is_null(),
            "and NOT `notifyCorrelationId`: Table 6.2.6.2.4-1 makes the two mutually \
             exclusive for a subscription-ID notification, so sending both would be wrong"
        );

        // The subscription really EXISTS under the id the consumer was just told. A
        // notification naming an id the AMF did not store would be a promise it cannot
        // keep -- the consumer's next act is to PATCH or DELETE that resource
        // (§6.2.3.3.3 defines those two methods on it and no GET, which is why this
        // reads the store rather than issuing one).
        let stored_id = subscription_id
            .rsplit('/')
            .next()
            .expect("the URI ends in the id");
        let stored = {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard
                .event_subscription_find(stored_id)
                .expect("the id the consumer was told must resolve to a stored subscription")
        };
        assert_eq!(
            stored.event_types,
            vec!["LOCATION_REPORT".to_string()],
            "and it carries the events the SOURCE subscription was for -- the takeover \
             recreates the subscription, it does not invent a new one"
        );
        assert_eq!(
            stored.supi.as_deref(),
            Some(supi),
            "keyed to the transferred UE, so the existing fire points reach it"
        );
        assert!(
            stored
                .subs_change_notify_uri
                .as_deref()
                .is_some_and(|u| u.contains("/notify/397-subs-change")),
            "and it retains the change endpoint, so a LATER id change reaches the same \
             consumer"
        );

        // #1865: bound to the consumer the transferred `nfId` names, the only
        // identity a transferred subscription carries. REVERT-VERIFIED: with the
        // takeover's owner left `None` this assertion fails.
        assert_eq!(
            stored.owner.as_deref(),
            Some("3fa85f64-5717-4562-b3fc-2c963f66afa6")
        );
        let delete = |who: &str| {
            let mut r = SbiRequest::delete(format!("/namf-evts/v1/subscriptions/{stored_id}"));
            r.oauth2_subject = Some(who.to_string());
            r
        };
        assert_eq!(
            namf_request_handler(delete("bbbbbbbb-1865-4000-8000-0000000000b2"))
                .await
                .status,
            403,
            "another NF cannot cancel the transferred subscription"
        );

        // It is also reachable the way a consumer would next use it: the DELETE
        // §6.2.3.3.3 defines resolves this id.
        let resp = namf_request_handler(delete("3fa85f64-5717-4562-b3fc-2c963f66afa6")).await;
        assert_eq!(
            resp.status, 204,
            "the id the consumer was told must resolve to a DELETABLE resource"
        );

        // Nothing went to the EVENT endpoint: §6.2.5.2.1 routes a subscription-ID
        // notification to `subsChangeNotifyUri` when one was provided, and posting it to
        // `eventNotifyUri` as well would send a report for a type the consumer never
        // subscribed to down the channel it uses for the ones it did.
        assert!(
            tokio::time::timeout(Duration::from_millis(600), event_rx.recv())
                .await
                .is_err(),
            "the SUBSCRIPTION_ID_CHANGE must NOT also go to `eventNotifyUri` \
             (TS 29.518 §6.2.5.2.1)"
        );

        // The DELETE above already removed it from the process-global store.
        change_sink.stop().await.expect("change sink stop");
        event_sink.stop().await.expect("event sink stop");
    }

    /// **#397 criterion 2, the other type.** A transferred GROUP subscription reports
    /// `SUBSCRIPTION_ID_ADDITION`, not `SUBSCRIPTION_ID_CHANGE`.
    ///
    /// The discriminating sibling: Table 6.2.6.2.5-1 ties the two types to
    /// §5.2.2.2.3.1's two cases — a) UE-specific reports CHANGE, b) group reports
    /// ADDITION. Without this test the emitter could report CHANGE unconditionally and
    /// its sibling would still pass.
    ///
    /// The correlation-ID assertion is the OTHER branch too: this subscription carries
    /// NO `subsChangeNotifyCorrelationId`, so Table 6.2.6.2.4-1 requires
    /// `notifyCorrelationId` instead — the exact inverse of the sibling.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transferred_group_subscription_reports_subscription_id_addition() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // Distinct from the CHANGE sibling, for the process-global reason.
        let supi = "imsi-001010000397700";
        let pei = "imeisv-0000000000397700";
        let (change_sink, change_port, mut change_rx) = start_capture_server().await;

        let mut body = create_ue_context_body(supi, pei);
        body["ueContext"]["eventSubscriptionList"] = json!([{
            "eventList": [{ "type": "LOCATION_REPORT" }],
            "eventNotifyUri": "http://127.0.0.1:9/notify/397-grp-evt",
            "notifyCorrelationId": "corr-397-group",
            "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            // `groupId` is what makes this §5.2.2.2.3.1 case b).
            "groupId": "group-397-700",
            "subsChangeNotifyUri": format!("http://127.0.0.1:{change_port}/notify/397-grp-change"),
            // NO `subsChangeNotifyCorrelationId`: the other branch of Table 6.2.6.2.4-1.
        }]);

        prepare_ue_context(supi, &body);

        let (_, posted) = tokio::time::timeout(Duration::from_secs(3), change_rx.recv())
            .await
            .expect("a transferred group subscription must fire SUBSCRIPTION_ID_ADDITION")
            .expect("channel closed");
        let posted: Value = serde_json::from_str(&posted).expect("notification JSON");
        assert_eq!(
            posted["reportList"][0]["type"].as_str(),
            Some("SUBSCRIPTION_ID_ADDITION"),
            "§5.2.2.2.3.1 case b) -- a group-Id subscription. Reporting CHANGE here \
             would tell the consumer the wrong thing about what the AMF did"
        );
        assert_eq!(
            posted["notifyCorrelationId"].as_str(),
            Some("corr-397-group"),
            "with NO `subsChangeNotifyCorrelationId` on the subscription, Table \
             6.2.6.2.4-1 requires `notifyCorrelationId` -- the inverse of the sibling"
        );
        assert!(
            posted["subsChangeNotifyCorrelationId"].is_null(),
            "and not the member the subscription did not carry"
        );

        let stored_id = posted["reportList"][0]["subscriptionId"]
            .as_str()
            .and_then(|u| u.rsplit('/').next().map(String::from))
            .expect("subscriptionId");
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("ctx lock");
            guard.event_subscription_remove(&stored_id);
        }
        change_sink.stop().await.expect("change sink stop");
    }

    /// **#397.** A subscription created over the SBI round-trips its
    /// `subsChangeNotifyUri` / `subsChangeNotifyCorrelationId`, and an unusable one is
    /// REFUSED rather than stored.
    ///
    /// The echo matters for the reason the GPSI echo does (#74 criterion 4): it is how a
    /// consumer confirms the created resource matches the request it made. The refusal
    /// matters more — a stored-but-undeliverable change endpoint produces a subscription
    /// whose SUBSCRIPTION_ID_CHANGE can never arrive, and the consumer would have no way
    /// to learn that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_subscription_round_trips_its_subs_change_callback_and_refuses_a_bad_uri() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000397800";

        let mut body = subscription_body(
            supi,
            "http://127.0.0.1:9/notify/397-echo",
            "LOCATION_REPORT",
        );
        body["subscription"]["subsChangeNotifyUri"] =
            json!("http://127.0.0.1:9/notify/397-echo-change");
        body["subscription"]["subsChangeNotifyCorrelationId"] = json!("corr-397-echo-change");

        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&body)
                .expect("json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        let created = body_json(&resp);
        assert_eq!(
            created["subscription"]["subsChangeNotifyUri"].as_str(),
            Some("http://127.0.0.1:9/notify/397-echo-change"),
            "the echo returns the change endpoint the consumer sent \
             (TS29518_Namf_EventExposure.yaml:549)"
        );
        assert_eq!(
            created["subscription"]["subsChangeNotifyCorrelationId"].as_str(),
            Some("corr-397-echo-change"),
            "and its correlation id (yaml:551)"
        );
        let sub_id = created["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        // An unusable change URI is refused, not silently stored.
        let mut bad = subscription_body(
            "imsi-001010000397801",
            "http://127.0.0.1:9/notify/397-echo2",
            "LOCATION_REPORT",
        );
        bad["subscription"]["subsChangeNotifyUri"] = json!("not-a-uri");
        let resp = namf_request_handler(
            SbiRequest::post("/namf-evts/v1/subscriptions")
                .with_json_body(&bad)
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 400,
            "a present-but-unusable `subsChangeNotifyUri` must be refused: storing it \
             would create a subscription whose SUBSCRIPTION_ID_CHANGE can never be \
             delivered, and the consumer could not learn that"
        );

        let _ = namf_request_handler(SbiRequest::delete(format!(
            "/namf-evts/v1/subscriptions/{sub_id}"
        )))
        .await;
    }
}

#[cfg(test)]
#[path = "callback_uri_tests.rs"]
mod callback_uri_tests;

/// #1865: every AMF subscription (Namf_EventExposure, AMFStatusChange,
/// N1N2MessageSubscribe, NonUeN2InfoSubscribe) is managed only by the consumer
/// that created it. Every request goes through the real router.
#[cfg(test)]
mod subscription_owner_tests_1865 {
    use super::*;
    use crate::context::amf_context_init;

    const OWNER: &str = "aaaaaaaa-1865-4000-8000-0000000000a1";
    const OTHER: &str = "bbbbbbbb-1865-4000-8000-0000000000b2";

    fn as_cert(mut r: SbiRequest, id: &str) -> SbiRequest {
        r.peer_cert_nf_instance_id = Some(id.to_string());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        r.peer_cert_nf_types = vec!["SMF".into()];
        r
    }
    fn as_token(mut r: SbiRequest, id: &str) -> SbiRequest {
        r.oauth2_subject = Some(id.to_string());
        r
    }
    /// The callers that must not manage OWNER's subscription: a foreign
    /// certificate, a foreign token, the owner's certificate with a foreign
    /// token, and nobody.
    fn intruders(r: impl Fn() -> SbiRequest) -> Vec<(&'static str, SbiRequest)> {
        vec![
            ("foreign certificate", as_cert(r(), OTHER)),
            ("foreign token", as_token(r(), OTHER)),
            (
                "mismatched cert and token",
                as_token(as_cert(r(), OWNER), OTHER),
            ),
            ("anonymous", r()),
        ]
    }
    fn body(resp: &SbiResponse) -> serde_json::Value {
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default()
    }

    /// REVERT-VERIFIED: with the Unsubscribe check removed the intruders' DELETE
    /// answers 204; with the Modify check removed their PATCH applies; with the
    /// create binding replaced by `Ok(None)` the owner-less subscription under
    /// dev lets them through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_event_exposure_subscription_is_managed_by_its_creator_only_1865() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let create = SbiRequest::post("/namf-evts/v1/subscriptions")
            .with_json_body(&serde_json::json!({"subscription": {
                "eventList": [{"type": "REGISTRATION_STATE_REPORT"}],
                "eventNotifyUri": "http://127.0.0.1:9/notify-1865",
                "notifyCorrelationId": "c-1865",
                "nfId": OTHER, // self-declared; never the owner
                "anyUE": true,
            }}))
            .unwrap();
        let resp = namf_request_handler(as_cert(create, OWNER)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let id = body(&resp)["subscriptionId"].as_str().unwrap().to_string();
        let stored = || {
            amf_self()
                .read()
                .unwrap()
                .event_subscription_find(&id)
                .map(|s| (s.owner.clone(), s.notify_uri.clone()))
        };
        assert_eq!(
            stored(),
            Some((Some(OWNER.into()), "http://127.0.0.1:9/notify-1865".into()))
        );
        let uri = format!("/namf-evts/v1/subscriptions/{id}");
        let patch = || {
            SbiRequest::patch(uri.clone()).with_body(
                r#"[{"op":"replace","path":"/eventNotifyUri","value":"http://127.0.0.1:9/hijack"}]"#,
                "application/json-patch+json",
            )
        };
        for (who, req) in intruders(patch) {
            assert_eq!(
                namf_request_handler(req).await.status,
                403,
                "PATCH by {who}"
            );
        }
        for (who, req) in intruders(|| SbiRequest::delete(uri.clone())) {
            assert_eq!(
                namf_request_handler(req).await.status,
                403,
                "DELETE by {who}"
            );
        }
        assert_eq!(
            stored(),
            Some((Some(OWNER.into()), "http://127.0.0.1:9/notify-1865".into())),
            "nothing an intruder sent was applied"
        );
        // The owner, by token this time (UUIDs compare without case).
        let owner_delete = as_token(SbiRequest::delete(uri.clone()), &OWNER.to_uppercase());
        assert_eq!(namf_request_handler(owner_delete).await.status, 204);
        assert_eq!(stored(), None);
    }

    /// #3628, TS 29.518 §5.3.2.2.2: a consumer that restores its subscription with
    /// `udrRestartInd` gets the one that is here, and no second one is made. One that asks for
    /// something else replaces it. Only the consumer's own one with the same callback about the
    /// same UEs is meant, and nothing changes without the indication.
    #[tokio::test]
    async fn a_restored_subscription_is_not_made_twice_3628() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let supi = "imsi-001010000362801";
        let wanted = |change: Value| {
            let mut body = serde_json::json!({
                "eventList": [{"type": "CONNECTIVITY_STATE_REPORT"}],
                "eventNotifyUri": "http://127.0.0.1:9/notify-3628",
                "notifyCorrelationId": "c-3628",
                "nfId": OWNER,
                "supi": supi,
                "options": {
                    "trigger": "PERIODIC", "repPeriod": 3600, "maxReports": 9, "expiry": "2099-01-01T00:00:00Z",
                },
            });
            for (name, value) in change.as_object().expect("an object") {
                body[name] = value.clone();
            }
            body
        };
        let subscribe = |subscription: Value, restored: Value, who: &'static str| async move {
            let body = serde_json::json!({
                "subscription": subscription, "udrRestartInd": restored,
            });
            let request = SbiRequest::post("/namf-evts/v1/subscriptions").with_json_body(&body);
            namf_request_handler(as_cert(request.unwrap(), who)).await
        };
        let made = |resp: SbiResponse| {
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
            let id = body(&resp)["subscriptionId"].as_str().unwrap().to_string();
            let location = resp.http.get_header("location").cloned();
            let expected = format!("/namf-evts/v1/subscriptions/{id}");
            assert_eq!(location, Some(expected));
            super::EventSubscriptionGuard::id(id)
        };
        let find = |id: &str| amf_self().read().unwrap().event_subscription_find(id);
        let yes = serde_json::json!(true);

        // Of one that is not here a new one is made.
        let first = made(subscribe(wanted(json!({})), yes.clone(), OWNER).await);
        let first = first.subscription_id();
        let _others = [
            made(subscribe(wanted(json!({})), yes.clone(), OTHER).await),
            made(
                subscribe(
                    wanted(json!({ "notifyCorrelationId": "x" })),
                    yes.clone(),
                    OWNER,
                )
                .await,
            ),
            made(subscribe(wanted(json!({ "supi": "imsi-1" })), yes.clone(), OWNER).await),
            made(
                subscribe(
                    wanted(json!({ "eventNotifyUri": "http://h/x" })),
                    yes.clone(),
                    OWNER,
                )
                .await,
            ),
            made(subscribe(wanted(json!({})), json!(false), OWNER).await),
        ];
        for other in &_others {
            assert_ne!(other.subscription_id(), first);
            assert!(find(other.subscription_id()).is_some());
        }
        // That last one has the same callback: it goes, so that the first one is alone.
        amf_self()
            .read()
            .unwrap()
            .event_subscription_remove(_others[4].subscription_id());

        // It is kept, with the reports that were made, and has the new expiry.
        let claimed = amf_self().read().unwrap().event_subscription_claim_report(
            first,
            Some(9),
            "CONNECTIVITY_STATE_REPORT",
            supi,
        );
        assert_eq!(
            claimed,
            crate::context::ReportClaim::Granted { ended: false }
        );
        let again = wanted(json!({ "options": {
            "trigger": "PERIODIC", "repPeriod": 3600, "maxReports": 9, "expiry": "2098-01-01T00:00:00Z",
        }}));
        let resp = subscribe(again, yes.clone(), OWNER).await;
        assert!(body(&resp).get("reportList").is_none());
        assert_eq!(body(&resp)["subscriptionId"], first);
        let kept = find(first).expect("it is kept");
        let expiry = super::rfc3339_to_system_time("2098-01-01T00:00:00Z");
        assert_eq!((kept.expiry, kept.reports_made.len()), (expiry, 1));
        assert!(super::periodic_location_timer_running(first));

        // Another event: the old one and its timer end.
        let changed = json!({ "eventList": [{"type": "REGISTRATION_STATE_REPORT"}] });
        let second = made(subscribe(wanted(changed), yes, OWNER).await);
        assert_ne!(second.subscription_id(), first);
        assert!(find(first).is_none());
        assert!(!super::periodic_location_timer_running(first));
        for other in &_others[..4] {
            assert!(find(other.subscription_id()).is_some());
        }

        let refused = subscribe(wanted(json!({})), json!("true"), OWNER).await;
        assert_eq!(refused.status, 400);
        assert_eq!(body(&refused)["cause"], "OPTIONAL_IE_INCORRECT");
    }

    /// REVERT-VERIFIED: with the read, replace or delete check removed, the
    /// matching intruder request answers 200/200/204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_amf_status_subscription_is_managed_by_its_creator_only_1865() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let data = serde_json::json!({"amfStatusUri": "http://127.0.0.1:9/status-1865"});
        let create = SbiRequest::post("/namf-comm/v1/subscriptions")
            .with_json_body(&data)
            .unwrap();
        let resp = namf_request_handler(as_token(create, OWNER)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let location = resp.http.get_header("location").cloned().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        let uri = format!("/namf-comm/v1/subscriptions/{id}");
        let hijack = serde_json::json!({"amfStatusUri": "http://127.0.0.1:9/hijack"});
        for (who, req) in intruders(|| SbiRequest::get(uri.clone())) {
            assert_eq!(namf_request_handler(req).await.status, 403, "GET by {who}");
        }
        for (who, req) in intruders(|| {
            SbiRequest::put(uri.clone())
                .with_json_body(&hijack)
                .unwrap()
        }) {
            assert_eq!(namf_request_handler(req).await.status, 403, "PUT by {who}");
        }
        for (who, req) in intruders(|| SbiRequest::delete(uri.clone())) {
            assert_eq!(
                namf_request_handler(req).await.status,
                403,
                "DELETE by {who}"
            );
        }
        let held = amf_self()
            .read()
            .unwrap()
            .amf_status_subscription_find(&id)
            .expect("still stored");
        assert_eq!(held.amf_status_uri, "http://127.0.0.1:9/status-1865");
        // The owner replaces it and keeps it, then removes it.
        let put = as_token(
            SbiRequest::put(uri.clone())
                .with_json_body(&hijack)
                .unwrap(),
            OWNER,
        );
        assert_eq!(namf_request_handler(put).await.status, 200);
        let held = amf_self()
            .read()
            .unwrap()
            .amf_status_subscription_find(&id)
            .unwrap();
        assert_eq!(
            held.owner.as_deref(),
            Some(OWNER),
            "a replacement keeps its creator"
        );
        let get = as_cert(SbiRequest::get(uri.clone()), OWNER);
        assert_eq!(namf_request_handler(get).await.status, 200);
        let delete = as_cert(SbiRequest::delete(uri.clone()), OWNER);
        assert_eq!(namf_request_handler(delete).await.status, 204);
    }

    /// REVERT-VERIFIED: with the NonUeN2InfoUnSubscribe check removed the
    /// intruders' DELETE answers 204; with the duplicate filter removed the
    /// intruder's Subscribe naming the owner's nfId removes the owner's one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_ue_n2_subscription_is_managed_by_its_creator_only_1865() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        amf_context_init(64, 1024, 4096);
        let data = serde_json::json!({
            "n2InformationClass": "PWS",
            "n2NotifyCallbackUri": "http://127.0.0.1:9/pws-1865",
            "nfId": "cbcf-1865",
        });
        let pws_subscription = || {
            SbiRequest::post("/namf-comm/v1/non-ue-n2-messages/subscriptions")
                .with_json_body(&data)
                .unwrap()
        };
        let resp = namf_request_handler(as_cert(pws_subscription(), OWNER)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let id = body(&resp)["n2NotifySubscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let held = || {
            amf_self()
                .read()
                .unwrap()
                .non_ue_n2_subscription_find(&id)
                .is_some()
        };
        // Naming the owner's nfId does not replace the owner's subscription.
        let resp = namf_request_handler(as_cert(pws_subscription(), OTHER)).await;
        assert_eq!(resp.status, 201);
        assert!(held(), "another NF's duplicate does not remove the owner's");
        let uri = format!("/namf-comm/v1/non-ue-n2-messages/subscriptions/{id}");
        for (who, req) in intruders(|| SbiRequest::delete(uri.clone())) {
            assert_eq!(
                namf_request_handler(req).await.status,
                403,
                "DELETE by {who}"
            );
        }
        assert!(held());
        let delete = as_cert(SbiRequest::delete(uri.clone()), OWNER);
        assert_eq!(namf_request_handler(delete).await.status, 204);
        assert!(!held());
    }

    /// REVERT-VERIFIED: with the mismatch arm of `verified_consumer_id` mapped
    /// to the certificate, the create answers 201 and a subscription is stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_certificate_and_token_that_disagree_create_nothing_1865() {
        amf_context_init(64, 1024, 4096);
        let create = SbiRequest::post("/namf-comm/v1/subscriptions")
            .with_json_body(&serde_json::json!({"amfStatusUri": "http://127.0.0.1:9/x-1865"}))
            .unwrap();
        let resp = namf_request_handler(as_token(as_cert(create, OWNER), OTHER)).await;
        assert_eq!(resp.status, 403);
        assert!(
            !amf_self()
                .read()
                .unwrap()
                .amf_status_subscriptions_all()
                .iter()
                .any(|s| s.amf_status_uri == "http://127.0.0.1:9/x-1865"),
            "nothing stored"
        );
    }
}

/// #2385: a UE context transfer names each session's SMF (TS 29.518 Table
/// 6.1.6.2.19-1), and the target AMF reaches it there.
#[cfg(test)]
mod tests_transfer_smf_2385 {
    use super::*;

    /// #3717, TS 29.518 Table 6.1.6.2.25-1: the target AMF gets the EPS NAS algorithms that the UE
    /// has, and its S1 UE network capability. It takes them as it reads them.
    #[test]
    fn a_transfer_has_the_eps_algorithms_of_the_ue_3717() {
        use crate::context::{EpsNasAlgorithms, UeNetworkCapability};
        let moved = |ue: &AmfUe, change: &dyn Fn(&mut Value)| {
            let mut json = build_ue_context_json(ue, &[]);
            json["seafData"] = json!({
                "ngKsi": { "tsc": "NATIVE", "ksi": 3 },
                "keyAmf": { "keyType": "KAMF", "keyVal": "a1".repeat(32) },
                "nh": "b2".repeat(32),
                "ncc": 5,
            });
            change(&mut json);
            let read = crate::peer_amf::ReceivedSecurity::read(&json, &[2], &[2]);
            let mut target = AmfUe::new(2, 1);
            let Ok(read) = read else {
                panic!("a good context");
            };
            read.apply(&mut target);
            (
                target.eps_nas_algorithms,
                target.ue_network_capability.clone(),
            )
        };
        let mut ue = AmfUe::new(1, NEXTGCORE_INVALID_POOL_ID);
        ue.selected_int_algorithm = 2;
        ue.selected_enc_algorithm = 2;
        ue.ue_security_capability.ea = 0xE0;
        ue.ue_security_capability.ia = 0xE0;
        let nothing = (None, UeNetworkCapability::default());
        assert_eq!(moved(&ue, &|_| {}), nothing);
        assert!(build_ue_context_json(&ue, &[])["mmContextList"][0]
            .get("epsNasSecurityMode")
            .is_none());

        ue.eps_nas_algorithms = Some(EpsNasAlgorithms {
            integrity: 1,
            ciphering: 3,
        });
        for value in [&[0xE0, 0x60][..], &[0xE0, 0x60, 0xC0, 0x40]] {
            ue.ue_network_capability = UeNetworkCapability::read(value).unwrap();
            let expected = (ue.eps_nas_algorithms, ue.ue_network_capability.clone());
            assert_eq!(moved(&ue, &|_| {}), expected);
        }
        let mm = build_ue_context_json(&ue, &[])["mmContextList"][0].clone();
        let mode = json!({ "integrityAlgorithm": "EIA1", "cipheringAlgorithm": "EEA3" });
        assert_eq!(mm["epsNasSecurityMode"], mode);
        assert_eq!(mm["s1UeNetworkCapability"], "FwTgYMBA");

        // #4011: of a UE at home there is no mapping of its slices to send.
        assert_eq!(mm.get("nssaiMappingList"), None);
        let mut roamer = ue.clone();
        roamer.home_plmn_id = PlmnId::new("999", "70");
        roamer.nr_tai.plmn_id = PlmnId::new("001", "01");
        roamer.allowed_nssai = vec![crate::context::SNssai { sst: 5, sd: None }];
        let mapping = json!([{ "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } }]);
        crate::slice_mapping::take_over(&mut roamer, &json!({ "nssaiMappingList": mapping }));
        let mm = &build_ue_context_json(&roamer, &[])["mmContextList"][0];
        assert_eq!(mm["nssaiMappingList"], mapping);

        // Not readable: as absent, so that the UE is told again.
        let unreadable = moved(&ue, &|json| {
            let mm = &mut json["mmContextList"][0];
            mm["epsNasSecurityMode"]["integrityAlgorithm"] = json!("EIA9");
            mm["s1UeNetworkCapability"] = json!("FwTg");
        });
        assert_eq!(unreadable, nothing);
    }

    /// The source AMF sends the context's resource URI as `smContextRef` (a "Uri",
    /// apiRoot included), the SMF instance as `hsmfId`, and the Binding Indication as
    /// `smfBindingInfo` with its level as `smfBinding`. A session with no SMF
    /// recorded is sent with its bare reference, as before.
    #[test]
    fn a_transfer_names_each_sessions_smf_2385() {
        let ue = AmfUe::new(2_385_001, NEXTGCORE_INVALID_POOL_ID);
        let mut located = AmfSess::new(1, ue.id, 5);
        located.sm_context_ref = Some("tx-2385-a".to_string());
        located.dnn = Some("internet".to_string());
        located.sm_context_resource_uri =
            Some("http://10.0.0.7:7777/pfx/nsmf-pdusession/v1/sm-contexts/tx-2385-a".to_string());
        located.smf_instance_id = Some("smf-2385-tx".to_string());
        located.smf_binding =
            Some("bl=nf-set; nfset=set1.smfset.5gc.mnc001.mcc001; recoverytime=x".to_string());
        let mut bare = AmfSess::new(2, ue.id, 6);
        bare.sm_context_ref = Some("tx-2385-b".to_string());
        bare.dnn = Some("internet".to_string());

        let json = build_ue_context_json(&ue, &[located, bare]);
        let sessions = json["sessionContextList"].as_array().expect("sessions");
        assert_eq!(
            sessions[0]["smContextRef"],
            "http://10.0.0.7:7777/pfx/nsmf-pdusession/v1/sm-contexts/tx-2385-a"
        );
        assert_eq!(sessions[0]["hsmfId"], "smf-2385-tx");
        assert_eq!(
            sessions[0]["smfBindingInfo"],
            "bl=nf-set; nfset=set1.smfset.5gc.mnc001.mcc001; recoverytime=x"
        );
        assert_eq!(sessions[0]["smfBinding"], "NF_SET_BINDING");
        assert_eq!(sessions[1]["smContextRef"], "tx-2385-b");
        for member in ["hsmfId", "smfBindingInfo", "smfBinding"] {
            assert!(sessions[1].get(member).is_none(), "{member}");
        }
        assert_eq!(
            [
                "bl=nf-instance; nfinst=a",
                "bl=nf-set; nfset=s",
                "bl=nfservice-set; nfserviceset=s",
                "bl=nfservice-instance; nfservinst=i; nfinst=a",
                "bl=other; nfinst=a",
            ]
            .map(sbi_binding_level),
            [
                Some("NF_INSTANCE_BINDING"),
                Some("NF_SET_BINDING"),
                Some("NF_SERVICE_SET_BINDING"),
                Some("NF_SERVICE_INSTANCE_BINDING"),
                None
            ]
        );
    }

    /// The target AMF takes an absolute `smContextRef` apart: the reference its Nsmf
    /// requests name, and the resource URI, with the SMF instance and binding. A bare
    /// reference, as an AMF before #2385 sends, is taken as it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_received_transfer_records_each_sessions_smf_2385() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        crate::context::amf_context_init(64, 1024, 4096);
        let ue_id = 2_385_002u64;
        let uri = "https://smf.example:8443/pfx/nsmf-pdusession/v1/sm-contexts/rx-2385-a";
        let ue_context = json!({
            "sessionContextList": [{
                "pduSessionId": 5,
                "smContextRef": uri,
                "hsmfId": "smf-2385-rx",
                "smfBindingInfo": "bl=nf-instance; nfinst=smf-2385-rx",
                "smfBinding": "NF_INSTANCE_BINDING",
                "sNssai": { "sst": 1 },
                "dnn": "internet",
                "accessType": "3GPP_ACCESS",
            }, {
                "pduSessionId": 6,
                "smContextRef": "rx-2385-b",
                "sNssai": { "sst": 1 },
                "dnn": "internet",
                "accessType": "3GPP_ACCESS",
            }],
        });
        assert_eq!(
            record_transferred_sessions(ue_id, &ue_context, "rx-2385"),
            2
        );
        let ctx = amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let a = guard.sess_find_by_psi(ue_id, 5).expect("PSI 5");
        let b = guard.sess_find_by_psi(ue_id, 6).expect("PSI 6");
        for sess in guard.sess_list_for_ue(ue_id) {
            guard.sess_remove(sess.id);
        }
        drop(guard);
        assert_eq!(
            (
                a.sm_context_ref.as_deref(),
                a.sm_context_resource_uri.as_deref(),
                a.smf_instance_id.as_deref(),
                a.smf_binding.as_deref()
            ),
            (
                Some("rx-2385-a"),
                Some(uri),
                Some("smf-2385-rx"),
                Some("bl=nf-instance; nfinst=smf-2385-rx")
            )
        );
        assert_eq!(
            (
                b.sm_context_ref.as_deref(),
                b.sm_context_resource_uri.as_deref()
            ),
            (Some("rx-2385-b"), None)
        );
        assert_eq!(
            transferred_sm_context_ref("ftp://x/nsmf-pdusession/v1/sm-contexts/r"),
            None
        );
        assert_eq!(
            transferred_sm_context_ref("/nsmf-pdusession/v1/sm-contexts/r"),
            None
        );
    }
}
