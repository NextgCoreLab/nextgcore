//! EAP-AKA' between the UE and the AUSF (TS 33.501 §6.1.3.1, TS 24.501 §5.4.1.2).
//!
//! The AUSF is the EAP server and the AMF passes the EAP packets on as they are: an
//! EAP-Request of the AUSF in an AUTHENTICATION REQUEST under T3560, the EAP-Response of
//! the UE in a request to the `eap-session` of the AUSF, as a step of the registration.
//! The final answer gives the KSEAF. The SECURITY MODE COMMAND then has the EAP-Success, or
//! the AUTHENTICATION REJECT the EAP-Failure.
//!
//! An AUTHENTICATION RESPONSE is not protected, so anyone on the radio connection can send
//! one. One that does not answer the outstanding EAP-Request is discarded, and T3560 goes
//! on. The logs name the code, the identifier and the length of an EAP packet, not more.

use super::*;
use crate::sbi_path::{
    call_ausf_eap_session, eap_header, EapSession, EapSessionAnswer, SbiError, SbiResult,
    EAP_RESPONSE,
};
use nextgcore_nas::fiveg::message::{parse_5gmm_message, AuthenticationResponse, FiveGmmMessage};

/// How many EAP-Requests one authentication takes. EAP-AKA' needs the challenge, and up to
/// four more for another key derivation function, a synchronisation failure, an identity
/// and a notification.
pub(super) const MAX_EAP_REQUESTS: u8 = 5;

/// The EAP exchange of a UE with its AUSF.
#[derive(Clone)]
pub(super) struct EapExchange {
    ausf: (String, u16),
    auth_ctx_id: String,
    /// The identifier of the EAP-Request the UE has not answered. `None` while the AUSF is
    /// asked, and after its final answer.
    outstanding: Option<u8>,
    /// How many EAP-Requests the UE got.
    requests: u8,
}

impl EapExchange {
    pub(super) fn new(session: EapSession) -> Self {
        Self {
            outstanding: eap_header(&session.request).map(|(_, identifier)| identifier),
            ausf: session.ausf,
            auth_ctx_id: session.auth_ctx_id,
            requests: 1,
        }
    }
}

pub(super) fn authentication_response(nas: &[u8]) -> Option<AuthenticationResponse> {
    match parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(nas)) {
        Ok(FiveGmmMessage::AuthenticationResponse(response)) => Some(response),
        _ => None,
    }
}

/// The EAP-Response in an AUTHENTICATION RESPONSE that answers the EAP-Request `asked`;
/// `None` in it when the message has no parameter at all. The error says why it is none.
fn eap_response_to(nas: &[u8], asked: u8) -> std::result::Result<Option<Vec<u8>>, String> {
    let response = authentication_response(nas).ok_or("it cannot be decoded")?;
    if response.authentication_response_parameter.is_some() {
        return Err("it has a RES*, which is for 5G-AKA".to_string());
    }
    let Some(eap) = response.eap_message else {
        return Ok(None);
    };
    match eap_header(&eap.data) {
        Some((EAP_RESPONSE, identifier)) if identifier == asked => Ok(Some(eap.data)),
        Some((code, identifier)) => Err(format!(
            "its EAP packet has code {code} and identifier {identifier}, asked was {asked}"
        )),
        None => Err(format!(
            "its EAP message of {} octets is no EAP packet",
            eap.data.len()
        )),
    }
}

impl UeNasContext {
    /// The identifier of the EAP-Request the UE has to answer, under T3560.
    pub(super) fn outstanding_eap_request(&self) -> Option<u8> {
        let t3560 = self
            .retx
            .as_ref()
            .is_some_and(|r| r.timer == NasProcTimer::T3560);
        self.procedure
            .eap
            .as_ref()
            .and_then(|e| e.outstanding)
            .filter(|_| t3560)
    }

    /// The SUPI this AMF has the UE authenticated as, when it is not the UE's SUCI that
    /// tells it: that of the 5G-GUTI or of the context from the old AMF.
    fn identified_supi(&self) -> Option<&str> {
        match &self.claimed_identity {
            Some(claim) => Some(&claim.supi),
            None if self.procedure.by_suci => None,
            None => self.amf_ue.supi.as_deref(),
        }
    }
}

impl NgapServer {
    /// Whether the UE's authentication is by EAP, its security mode control included.
    pub(super) fn eap_runs(&self, amf_ue_ngap_id: u64) -> bool {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.procedure.eap.is_some())
            .unwrap_or(false)
    }

    pub(super) fn eap_request_outstanding(&self, amf_ue_ngap_id: u64) -> bool {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.outstanding_eap_request().is_some())
            .unwrap_or(false)
    }

    /// An AUTHENTICATION RESPONSE in an EAP authentication: give the AUSF its EAP-Response.
    pub(super) fn handle_eap_response(&mut self, amf_ue_ngap_id: u64, nas: &[u8]) {
        let taken = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let asked = s
                .outstanding_eap_request()
                .ok_or("no EAP-Request is outstanding")?;
            let response = eap_response_to(nas, asked)?;
            let exchange = s.procedure.eap.as_mut().ok_or("no EAP runs")?;
            exchange.outstanding = None;
            let session = (exchange.ausf.clone(), exchange.auth_ctx_id.clone());
            s.retx = None;
            Ok::<_, String>((session, response))
        });
        let ((ausf, auth_ctx_id), response) = match taken {
            Some(Ok(taken)) => taken,
            Some(Err(why)) => {
                log::warn!(
                    "UE {amf_ue_ngap_id}: AUTHENTICATION RESPONSE discarded, {why} \
                     (TS 24.501 §5.4.1.2.4)"
                );
                return;
            }
            None => return,
        };
        match &response {
            Some(eap) => log::info!(
                "UE {amf_ue_ngap_id}: EAP-Response {} of {} octets, to the AUSF",
                eap[1],
                eap.len()
            ),
            None => log::warn!("UE {amf_ue_ngap_id}: no EAP message in its response"),
        }
        self.begin_step(amf_ue_ngap_id, StepKind::EapSession, move |_| async move {
            StepResult::EapSession(
                call_ausf_eap_session((&ausf.0, ausf.1), &auth_ctx_id, response.as_deref()).await,
            )
        });
    }

    /// Go on with the AUSF's answer to an EAP-Response: the next EAP-Request for the UE, or
    /// the result of the authentication.
    pub(super) async fn apply_eap_answer(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        answer: SbiResult<EapSessionAnswer>,
    ) -> Result<()> {
        let result = match answer {
            Ok(EapSessionAnswer::Request {
                request,
                auth_ctx_id,
            }) => match self.next_eap_request(amf_ue_ngap_id, &request, auth_ctx_id) {
                Ok(nas) => {
                    let ngap_pdu = self
                        .send_nas_pdu(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &nas)
                        .await?;
                    self.arm_retx(
                        amf_ue_ngap_id,
                        NasProcTimer::T3560,
                        ngap_pdu,
                        RetxNas::Plain,
                    );
                    return Ok(());
                }
                Err(e) => Err(e),
            },
            Ok(EapSessionAnswer::Result(result)) => {
                let expected = self
                    .ue_auth_state
                    .with_mut(amf_ue_ngap_id, |s| s.identified_supi().map(str::to_string))
                    .flatten();
                match (&result.supi, expected) {
                    // The UE stays who it is: this answer is about somebody else.
                    (Some(supi), Some(expected)) if result.success && *supi != expected => {
                        Err(SbiError::ResponseParseError(
                            "the AUSF authenticated another subscriber than the one asked for"
                                .to_string(),
                        ))
                    }
                    _ => Ok(result),
                }
            }
            Err(e) => Err(e),
        };
        self.apply_authentication_result(association_id, amf_ue_ngap_id, ran_ue_ngap_id, result)
            .await
    }

    /// The AUTHENTICATION REQUEST for the next EAP-Request of the exchange, with the ngKSI
    /// and the ABBA of the first one.
    fn next_eap_request(
        &mut self,
        amf_ue_ngap_id: u64,
        request: &[u8],
        auth_ctx_id: Option<String>,
    ) -> SbiResult<Vec<u8>> {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| {
                let exchange = s.procedure.eap.as_mut()?;
                if exchange.requests >= MAX_EAP_REQUESTS {
                    return None;
                }
                exchange.requests += 1;
                exchange.outstanding = eap_header(request).map(|(_, identifier)| identifier);
                if let Some(id) = auth_ctx_id {
                    exchange.auth_ctx_id = id;
                }
                log::info!(
                    "UE {amf_ue_ngap_id}: EAP-Request {} of {} octets, number {} of this \
                     authentication",
                    request[1],
                    request.len(),
                    exchange.requests
                );
                Some(gmm_build::build_eap_authentication_request(
                    &s.amf_ue, request,
                ))
            })
            .flatten()
            .ok_or_else(|| {
                SbiError::ResponseParseError(format!(
                    "the AUSF has more than {MAX_EAP_REQUESTS} EAP-Requests for one authentication"
                ))
            })
    }
}
