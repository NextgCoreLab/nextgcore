//! Who sent a Model D request (TS 33.501 §13.3.1.2, §13.4.1.3.2).
//!
//! With delegated discovery the SCP requests the access token for the consumer,
//! so it must know who the consumer is. The request names it in
//! `3gpp-Sbi-Discovery-requester-nf-instance-id` and `-requester-nf-type`, which
//! are only a claim. [`identify`] accepts the claim when the client certificate of
//! the connection or the consumer's Client Credentials Assertion (CCA,
//! `3gpp-Sbi-Client-Credentials`) shows it, and refuses the request otherwise.

use nextgcore_sbi::cca_x5c::{check_cca_claims, verify_cca};
use nextgcore_sbi::constants::{custom_header, discovery_header};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::oauth::TokenConsumer;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::types::NfType;

use crate::proxy::{forwarded_client_cert, nf_type_from_str};

/// The NF type a CCA for a token request names as audience (TS 33.501 §13.3.8.2).
const CCA_AUDIENCE: &str = "NRF";

/// What shows that a request comes from the consumer it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// The consumer's own client certificate, verified on this connection.
    Certificate,
    /// The consumer's CCA, verified by this SCP.
    Assertion,
    /// The consumer's CCA, not verified here: the NRF decides. Dev profile only.
    NrfDecides,
}

/// The consumer of a request, and what shows it.
#[derive(Clone)]
pub struct Consumer {
    /// The identity, and the CCA and certificate to pass on, for the token request.
    pub token: TokenConsumer,
    pub proof: Proof,
}

impl Consumer {
    /// Whether a cached token may serve this request. Only when this SCP itself
    /// verified the consumer: a cached token is handed out without the NRF.
    pub fn may_use_cached_token(&self) -> bool {
        self.proof != Proof::NrfDecides
    }
}

/// Why the consumer of a request was not accepted. Neither variant carries
/// anything of the assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The request does not say who the consumer is: `header` is missing or unusable.
    MissingInfo {
        header: &'static str,
        reason: &'static str,
    },
    /// The request says who the consumer is, and that is not shown.
    NotShown(String),
}

/// What [`identify`] accepts as proof.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// The production SBI profile: a client certificate is always required.
    pub production: bool,
    /// The CAs that issue the NFs' CCA signing certificates (DER). `None`: this
    /// SCP cannot verify a CCA.
    pub cca_trust_anchors: Option<&'a [Vec<u8>]>,
}

fn header<'r>(request: &'r SbiRequest, name: &str) -> Option<&'r str> {
    request
        .http
        .get_header(name)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

/// Establish which NF Service Consumer sent `request`, at time `now` (seconds
/// since the epoch).
pub fn identify(request: &SbiRequest, policy: Policy<'_>, now: u64) -> Result<Consumer, Refusal> {
    let missing = |header, reason| Refusal::MissingInfo { header, reason };
    let not_shown = |why: &str| Refusal::NotShown(why.to_string());

    let id = header(request, discovery_header::REQUESTER_NF_INSTANCE_ID).ok_or(missing(
        discovery_header::REQUESTER_NF_INSTANCE_ID,
        "required to request an access token for the consumer",
    ))?;
    let nf_type = header(request, discovery_header::REQUESTER_NF_TYPE)
        .and_then(nf_type_from_str)
        .ok_or(missing(
            discovery_header::REQUESTER_NF_TYPE,
            "not a known NF type",
        ))?;
    let cca = header(request, custom_header::CLIENT_CREDENTIALS);

    let mut token = TokenConsumer::new(id, nf_type);
    if let Some(cca) = cca {
        token = token.with_cca(cca);
    }
    let accepted = |proof| {
        Ok(Consumer {
            token: token.clone(),
            proof,
        })
    };
    let claims_name_consumer = |cca: &str| {
        check_cca_claims(cca, id, CCA_AUDIENCE, now).map_err(|e| Refusal::NotShown(e.to_string()))
    };

    if let Some(cert_id) = request.peer_cert_nf_instance_id.as_deref() {
        let cert_types: Vec<NfType> = request
            .peer_cert_nf_types
            .iter()
            .filter_map(|t| nf_type_from_str(t))
            .collect();

        if same_nf_instance_id(cert_id, id) {
            if request.peer_cert_nf_types.is_empty() {
                if policy.production {
                    return Err(not_shown("the client certificate names no NF type"));
                }
            } else if !cert_types.contains(&nf_type) {
                return Err(not_shown(
                    "the claimed NF type is not in the client certificate",
                ));
            }
            // The certificate is the proof; a CCA next to it must not contradict it.
            if let Some(cca) = cca {
                claims_name_consumer(cca)?;
            }
            // The NRF cannot see this certificate on the SCP's connection, so it
            // goes with the token request. Only here: another SCP's certificate
            // would name that SCP as the consumer.
            return Ok(Consumer {
                token: token
                    .clone()
                    .with_forwarded_cert(forwarded_client_cert(request)),
                proof: Proof::Certificate,
            });
        }

        // Another SCP relays the request, so its certificate says nothing about
        // the consumer (TS 33.501 §13.3.8.1): the CCA has to, and only one that
        // this SCP verified counts.
        if cert_types.contains(&NfType::Scp) {
            let cca = cca.ok_or(not_shown(
                "the request was relayed by another SCP without a client credentials assertion",
            ))?;
            let anchors = policy.cca_trust_anchors.ok_or(not_shown(
                "the request was relayed by another SCP and this SCP has no trust anchors to \
                 verify the client credentials assertion",
            ))?;
            verify_cca(cca, id, CCA_AUDIENCE, anchors, now)
                .map_err(|e| Refusal::NotShown(e.to_string()))?;
            return accepted(Proof::Assertion);
        }
        return Err(not_shown(
            "the client certificate names another NF instance",
        ));
    }

    if policy.production {
        return Err(not_shown("no client certificate names the consumer"));
    }
    let cca = cca.ok_or(not_shown(
        "neither a client certificate nor a client credentials assertion names the consumer",
    ))?;
    match policy.cca_trust_anchors {
        Some(anchors) => {
            verify_cca(cca, id, CCA_AUDIENCE, anchors, now)
                .map_err(|e| Refusal::NotShown(e.to_string()))?;
            accepted(Proof::Assertion)
        }
        None => {
            claims_name_consumer(cca)?;
            accepted(Proof::NrfDecides)
        }
    }
}

/// The start-up warning for an SCP that cannot verify CCAs itself, or `None` when
/// it can.
pub fn missing_trust_anchors_warning(production: bool, has_anchors: bool) -> Option<&'static str> {
    match (has_anchors, production) {
        (true, _) => None,
        (false, true) => Some(
            "scp.sbi.oauth2.cca_trust_anchors is not set: Model D requests that show the consumer \
             only by a client credentials assertion, as those relayed by another SCP do, will be \
             refused",
        ),
        (false, false) => Some(
            "scp.sbi.oauth2.cca_trust_anchors is not set: for a consumer without a client \
             certificate the NRF alone decides whether its client credentials assertion is valid; \
             access tokens for such consumers are not cached",
        ),
    }
}
