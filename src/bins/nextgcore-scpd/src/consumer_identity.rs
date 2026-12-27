//! Who sent a request with delegated discovery (TS 33.501 §13.3.1.2, §13.3.1.3,
//! §13.4.1.3.2).
//!
//! The SCP asks the NRF for producers and for the access token in place of the consumer,
//! so it must know who the consumer is. The request names it in the
//! `3gpp-Sbi-Discovery-requester-*` headers, which are only a claim. [`Sender::of`]
//! establishes the NF from the client certificate of the connection or the consumer's
//! Client Credentials Assertion (CCA, `3gpp-Sbi-Client-Credentials`). The certificate of
//! an SCP or a SEPP shows no consumer: they are relays. The claims are then compared with
//! that NF, for the token by [`Sender::consumer`] and for the discovery by
//! [`Sender::check_requester`].

use std::collections::BTreeMap;

use nextgcore_sbi::cca_x5c::{
    cert_reference_from_jose_header, check_cca_claims, verify_cca, CcaCertReference,
    CCA_MAX_LIFETIME_SECS,
};
use nextgcore_sbi::constants::{custom_header, discovery_header};
use nextgcore_sbi::message::{PlmnId, SbiRequest};
use nextgcore_sbi::oauth::{TokenConsumer, TokenPlmns};
use nextgcore_sbi::owner_binding::{same_nf_instance_id, RELAY_NF_TYPES};
use nextgcore_sbi::peer_cert::nf_types_from_der;
use nextgcore_sbi::types::NfType;

use crate::binding::nf_type_of_user_agent;
use crate::next_hop::{is_in_domain, plain_host, NextHops, Plmn};
use crate::proxy::{forwarded_client_cert, nf_type_from_str};

/// The NF type a CCA for a token request or a discovery names as audience (TS 33.501
/// §13.3.8.2).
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

/// What [`Sender::of`] accepts as proof.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// The production SBI profile: a client certificate is always required.
    pub production: bool,
    /// The CAs that issue the NFs' CCA signing certificates (DER). `None`: this
    /// SCP cannot verify a CCA.
    pub cca_trust_anchors: Option<&'a [Vec<u8>]>,
}

/// What the SCP knows of itself, to compare a requester with.
#[derive(Clone, Copy)]
pub struct Own<'a> {
    pub next_hops: &'a NextHops,
    pub fqdn: &'a str,
    /// The production SBI profile.
    pub production: bool,
}

impl Own<'_> {
    /// Whether a host name is that of this SCP or one in its domain.
    fn has_in_domain(&self, host: &str) -> bool {
        let fqdn = plain_host(self.fqdn);
        // A domain of one label is that of others too.
        let domain = fqdn
            .split_once('.')
            .map(|(_, domain)| domain)
            .filter(|domain| domain.contains('.'));
        is_in_domain(&plain_host(host), domain.unwrap_or(&fqdn))
    }
}

fn header<'r>(request: &'r SbiRequest, name: &str) -> Option<&'r str> {
    request
        .http
        .get_header(name)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

/// Whether a certificate with these NF types is of an NF that relays requests of others.
/// Stricter than `owner_binding::is_relay_certificate`: one relay type is enough, as the
/// proof is for an access token.
fn names_a_relay(nf_types: &[String]) -> bool {
    nf_types.iter().any(|t| {
        RELAY_NF_TYPES
            .iter()
            .any(|relay| relay.eq_ignore_ascii_case(t.trim()))
    })
}

/// Whether the connection is that of a SEPP and of nothing else.
fn is_from_a_sepp(request: &SbiRequest) -> bool {
    let types = &request.peer_cert_nf_types;
    !types.is_empty() && types.iter().all(|t| t.trim().eq_ignore_ascii_case("SEPP"))
}

/// The JSON of a part of a JWT.
fn jwt_part(jwt: &str, part: usize) -> Option<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let part = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(part)?).ok()?;
    serde_json::from_slice(&part).ok()
}

/// The NF instance that a CCA says it is of.
fn subject_of(cca: &str) -> Result<String, String> {
    jwt_part(cca, 1)
        .and_then(|claims| Some(claims.get("sub")?.as_str()?.to_string()))
        .ok_or("the client credentials assertion names no NF instance".to_string())
}

/// Whether the subject of a CCA, and the issuer if it names one, is this NF instance.
fn is_cca_of(cca: &str, nf_instance_id: &str) -> bool {
    let is = |claim: Option<&serde_json::Value>| {
        claim
            .and_then(|id| id.as_str())
            .is_some_and(|id| same_nf_instance_id(id, nf_instance_id))
    };
    jwt_part(cca, 1).is_some_and(|claims| {
        is(claims.get("sub")) && (claims.get("iss").is_none() || is(claims.get("iss")))
    })
}

/// Whether the audience of the consumer's assertion has the NF type of the producer (TS
/// 33.501 §13.3.8.2). When the request does not say which type that is, every one but the
/// NRF counts. The producer verifies the assertion, the SCP does not here.
pub fn assertion_is_for_the_producer(request: &SbiRequest) -> bool {
    let audience = header(request, custom_header::CLIENT_CREDENTIALS)
        .and_then(|cca| jwt_part(cca, 1)?.get("aud").cloned());
    let audience = match audience {
        Some(serde_json::Value::Array(types)) => types,
        one => one.into_iter().collect(),
    };
    let producer = header(request, discovery_header::TARGET_NF_TYPE);
    audience
        .iter()
        .filter_map(|nf_type| nf_type.as_str())
        .any(|nf_type| match producer {
            Some(producer) => nf_type.eq_ignore_ascii_case(producer),
            None => !nf_type.eq_ignore_ascii_case(CCA_AUDIENCE),
        })
}

/// The NF types of the certificate that signed a CCA.
fn nf_types_of_signer(cca: &str) -> Vec<String> {
    match jwt_part(cca, 0).map(|jose| cert_reference_from_jose_header(&jose)) {
        Some(Ok(CcaCertReference::Chain(chain))) => nf_types_from_der(chain.leaf()),
        _ => Vec::new(),
    }
}

/// Who sent a request, as far as the connection and the CCA show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sender {
    /// This NF.
    Nf {
        nf_instance_id: String,
        /// Those in its certificate. Empty under dev: not known.
        nf_types: Vec<String>,
        proof: Proof,
    },
    /// An NF of another PLMN, whose request a SEPP relayed without a CCA. That PLMN has
    /// authenticated it (TS 33.501 §13.4.1.5.3.3), and this SCP can check only the PLMN.
    OtherPlmn,
    /// Nothing shows who it is. Dev profile only.
    Unknown,
}

impl Sender {
    /// Establish who sent `request`, at time `now` (seconds since the epoch).
    /// `needs_token`: an access token is requested for it. `Err` says why the request is
    /// refused.
    pub fn of(
        request: &SbiRequest,
        policy: Policy<'_>,
        needs_token: bool,
        now: u64,
    ) -> Result<Self, String> {
        let cca = header(request, custom_header::CLIENT_CREDENTIALS);
        let verified = |cca: &str, anchors: &[Vec<u8>]| {
            let nf_instance_id = subject_of(cca)?;
            verify_cca(cca, &nf_instance_id, CCA_AUDIENCE, anchors, now)
                .map_err(|e| e.to_string())?;
            let time = |name| jwt_part(cca, 1)?.get(name)?.as_u64();
            let lifetime = time("exp").zip(time("iat"));
            if lifetime.is_none_or(|(exp, iat)| exp.saturating_sub(iat) > CCA_MAX_LIFETIME_SECS) {
                return Err(format!(
                    "the client credentials assertion is valid for more than \
                     {CCA_MAX_LIFETIME_SECS} s"
                ));
            }
            let nf_types = nf_types_of_signer(cca);
            if policy.production && nf_types.is_empty() {
                return Err(
                    "the signing certificate of the client credentials assertion names no NF type"
                        .to_string(),
                );
            }
            Ok(Self::Nf {
                nf_instance_id,
                nf_types,
                proof: Proof::Assertion,
            })
        };

        if let Some(cert_id) = request.peer_cert_nf_instance_id.as_deref() {
            // An SCP or a SEPP relays the requests of others, so its certificate says
            // nothing about the consumer (TS 33.501 §13.3.8.1), whatever else it names and
            // also when the request claims to be from the relay: the CCA has to, and only
            // one that this SCP verified counts.
            if names_a_relay(&request.peer_cert_nf_types) {
                return match (cca, policy.cca_trust_anchors) {
                    (Some(cca), Some(anchors)) => verified(cca, anchors),
                    (Some(_), None) => Err(
                        "the request was relayed by another SCP or a SEPP and this SCP has no \
                         trust anchors to verify the client credentials assertion"
                            .to_string(),
                    ),
                    (None, _) if is_from_a_sepp(request) => Ok(Self::OtherPlmn),
                    (None, _) => Err(
                        "the request was relayed by another SCP or a SEPP without a client \
                         credentials assertion"
                            .to_string(),
                    ),
                };
            }
            if policy.production && request.peer_cert_nf_types.is_empty() {
                return Err("the client certificate names no NF type".to_string());
            }
            // The certificate is the proof; a CCA next to it must not contradict it.
            if let Some(cca) = cca {
                if needs_token {
                    check_cca_claims(cca, cert_id, CCA_AUDIENCE, now).map_err(|e| e.to_string())?;
                } else if !is_cca_of(cca, cert_id) {
                    // It may be for the producer alone (TS 33.501 §13.3.8.2), which then
                    // checks the rest.
                    return Err(
                        "the client credentials assertion is not of the NF in the client \
                         certificate"
                            .to_string(),
                    );
                }
            }
            return Ok(Self::Nf {
                nf_instance_id: cert_id.to_string(),
                nf_types: request.peer_cert_nf_types.clone(),
                proof: Proof::Certificate,
            });
        }

        if policy.production {
            return Err("no client certificate names the consumer".to_string());
        }
        match (cca, policy.cca_trust_anchors) {
            (Some(cca), Some(anchors)) => verified(cca, anchors),
            (Some(cca), None) => {
                let nf_instance_id = subject_of(cca)?;
                check_cca_claims(cca, &nf_instance_id, CCA_AUDIENCE, now)
                    .map_err(|e| e.to_string())?;
                Ok(Self::Nf {
                    nf_instance_id,
                    nf_types: Vec::new(),
                    proof: Proof::NrfDecides,
                })
            }
            (None, _) => Ok(Self::Unknown),
        }
    }

    /// The consumer to request an access token for. `None`: none is requested for this
    /// one, as its own PLMN does that.
    pub fn consumer(&self, request: &SbiRequest) -> Result<Option<Consumer>, Refusal> {
        if *self == Self::OtherPlmn {
            return Ok(None);
        }
        // Said first, also when nothing shows who it is.
        let (id, nf_type) = claimed_consumer(request)?;
        let Self::Nf {
            nf_instance_id,
            nf_types,
            proof,
        } = self
        else {
            return Err(Refusal::NotShown(
                "neither a client certificate nor a client credentials assertion names the consumer"
                    .to_string(),
            ));
        };
        check_instance(id, nf_instance_id)?;
        check_nf_type(nf_type.to_str(), nf_types)?;
        let mut token = TokenConsumer::new(id, nf_type);
        if let Some(cca) = header(request, custom_header::CLIENT_CREDENTIALS) {
            token = token.with_cca(cca);
        }
        // The NRF cannot see this certificate on the SCP's connection, so it goes with the
        // token request. Only here: a relay's certificate would name the relay as the
        // consumer.
        if *proof == Proof::Certificate {
            token = token.with_forwarded_cert(forwarded_client_cert(request));
        }
        token = token.with_plmns(named_plmn(request).map(TokenPlmns::on_behalf_of));
        Ok(Some(Consumer {
            token,
            proof: *proof,
        }))
    }

    /// Check what the discovery `factors` of the request say about the requester, and add
    /// what they do not say, so that the NRF and the producers are asked for the NF that
    /// sent it. A missing NF type is added only with `add_nf_type`.
    pub fn check_requester(
        &self,
        request: &SbiRequest,
        factors: &mut BTreeMap<String, String>,
        add_nf_type: bool,
        own: Own<'_>,
    ) -> Result<(), Refusal> {
        factors.retain(|name, value| !name.starts_with("requester-") || !value.is_empty());
        if let Self::Nf {
            nf_instance_id,
            nf_types,
            proof,
        } = self
        {
            match factors.get(NF_INSTANCE_ID) {
                Some(id) => check_instance(id, nf_instance_id)?,
                None if *proof == Proof::NrfDecides => {}
                None => {
                    factors.insert(NF_INSTANCE_ID.to_string(), nf_instance_id.clone());
                }
            }
            match factors.get(NF_TYPE) {
                Some(nf_type) => check_nf_type(nf_type, nf_types)?,
                None if add_nf_type => {
                    // One with several says in its User-Agent which it is.
                    let agent = header(request, "User-Agent").and_then(nf_type_of_user_agent);
                    let nf_type = agent
                        .map(|t| t.to_str().to_string())
                        .filter(|t| names_nf_type(nf_types, t))
                        .or_else(|| nf_types.first().map(|t| t.trim().to_string()));
                    if let Some(nf_type) = nf_type {
                        factors.insert(NF_TYPE.to_string(), nf_type);
                    }
                }
                None => {}
            }
        }
        self.check_plmn(request, factors, own)?;
        match self {
            Self::Nf { proof, .. } if *proof != Proof::NrfDecides => {}
            Self::OtherPlmn => log::info!(
                "SCP: a SEPP relayed a request without a client credentials assertion: the NF \
                 instance and NF type of the requester are not verified and go to the NRF as \
                 the other PLMN states them"
            ),
            _ => log::warn!(
                "SCP: the requester of a delegated discovery is not verified (dev SBI profile)"
            ),
        }
        Ok(())
    }

    /// The PLMN of the requester. No NF certificate has it, so an NF here can only be in a
    /// PLMN of this SCP. For one behind a SEPP that SEPP has checked
    /// `3gpp-Sbi-Originating-Network-Id` (TS 33.501 §5.9.3.2).
    fn check_plmn(
        &self,
        request: &SbiRequest,
        factors: &mut BTreeMap<String, String>,
        own: Own<'_>,
    ) -> Result<(), Refusal> {
        let Own {
            next_hops,
            production,
            ..
        } = own;
        let refused = |why: String| Err(Refusal::NotShown(why));
        let claimed = factors.get(PLMN_LIST).map(|list| {
            serde_json::from_str::<serde_json::Value>(list)
                .ok()
                .filter(|list| list.as_array().is_some_and(|l| !l.is_empty()))
                .and_then(|list| {
                    let plmns = Plmn::list_of(&list);
                    (list.as_array().map(Vec::len) == Some(plmns.len())).then_some(plmns)
                })
        });
        if matches!(claimed, Some(None)) {
            return refused(format!(
                "{} is no list of PLMN IDs",
                discovery_header::REQUESTER_PLMN_LIST
            ));
        }
        let claimed = claimed.flatten();
        let unknown_own = || {
            format!(
                "this SCP does not know its own PLMNs, so it cannot check the PLMN of the \
                 requester: {OWN_PLMN_SETTING} is not set"
            )
        };

        let network = header(request, custom_header::ORIGINATING_NETWORK_ID);
        let behind_a_sepp = is_from_a_sepp(request);
        // Without certificates (dev) a SEPP shows itself by this header only.
        if behind_a_sepp || (*self == Self::Unknown && network.is_some()) {
            if factors.contains_key(SNPN_LIST) {
                return refused(format!(
                    "{}{SNPN_LIST} is not for a request that a SEPP relayed from a PLMN",
                    discovery_header::PREFIX
                ));
            }
            // Its PLMN, as far as the name has one. Every name below 3gppnetwork.org does.
            let fqdn = factors.get(FQDN).map(|fqdn| plain_host(fqdn));
            let fqdn_plmn = fqdn.as_deref().and_then(Plmn::of_host);
            let is_wrong_name = |network: Option<Plmn>| {
                fqdn.as_deref().is_some_and(|fqdn| {
                    own.has_in_domain(fqdn)
                        || (is_in_domain(fqdn, "3gppnetwork.org")
                            && (fqdn_plmn.is_none() || fqdn_plmn != network))
                })
            };
            let wrong_name = || {
                refused(format!(
                    "{}{FQDN} is not a name in the network that the SEPP relayed the request from",
                    discovery_header::PREFIX
                ))
            };
            let Some(network) = network else {
                // A verified consumer needs none, as long as it claims no PLMN.
                if *self == Self::OtherPlmn || claimed.is_some() {
                    return refused(format!(
                        "a SEPP relayed the request without {}, which shows the PLMN of the \
                         requester",
                        custom_header::ORIGINATING_NETWORK_ID
                    ));
                }
                if is_wrong_name(None) {
                    return wrong_name();
                }
                return Ok(());
            };
            let Some((plmn, id)) = Plmn::of_network_id(network) else {
                return refused(format!(
                    "{} does not name one PLMN",
                    custom_header::ORIGINATING_NETWORK_ID
                ));
            };
            if next_hops.is_own(plmn) {
                return refused(format!(
                    "{} of a request that a SEPP relayed names a PLMN of this SCP",
                    custom_header::ORIGINATING_NETWORK_ID
                ));
            }
            if !next_hops.knows_own_plmn() {
                if production {
                    return refused(unknown_own());
                }
                log::warn!("SCP: {}", unknown_own());
            }
            if is_wrong_name(Some(plmn)) {
                return wrong_name();
            }
            match claimed {
                Some(claimed) if claimed != [plmn] => {
                    return refused(format!(
                        "{} is not the network in {}",
                        discovery_header::REQUESTER_PLMN_LIST,
                        custom_header::ORIGINATING_NETWORK_ID
                    ))
                }
                Some(_) => {}
                None => {
                    factors.insert(PLMN_LIST.to_string(), serde_json::json!([id]).to_string());
                }
            }
            return Ok(());
        }

        let Some(claimed) = claimed.filter(|_| *self != Self::Unknown) else {
            return Ok(());
        };
        if !next_hops.knows_own_plmn() {
            if production {
                return refused(unknown_own());
            }
            log::warn!("SCP: {}", unknown_own());
            return Ok(());
        }
        if !claimed.into_iter().all(|plmn| next_hops.is_own(plmn)) {
            return refused(format!(
                "{} names a PLMN that is not one of this SCP",
                discovery_header::REQUESTER_PLMN_LIST
            ));
        }
        Ok(())
    }
}

/// `nnrf-disc` parameters about the requester.
const NF_INSTANCE_ID: &str = "requester-nf-instance-id";
const NF_TYPE: &str = "requester-nf-type";
const PLMN_LIST: &str = "requester-plmn-list";
const SNPN_LIST: &str = "requester-snpn-list";
const FQDN: &str = "requester-nf-instance-fqdn";

/// Where the PLMNs of this SCP are set.
const OWN_PLMN_SETTING: &str = "scp.plmn_ids (--plmn-id, SCP_PLMN_IDS)";

/// The NF instance and NF type that a request names as its consumer. Both are required to
/// request an access token.
pub fn claimed_consumer(request: &SbiRequest) -> Result<(&str, NfType), Refusal> {
    let missing = |header, reason| Refusal::MissingInfo { header, reason };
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
    Ok((id, nf_type))
}

/// The PLMN that a consumer here asks for with the producer: the token is to name it (TS 29.510
/// Table 6.3.5.2.2-1, `requesterPlmn`), and the NRF checks that the consumer is of it. `None`
/// for a list of several, and for a consumer of another PLMN.
pub(crate) fn named_plmn(request: &SbiRequest) -> Option<PlmnId> {
    if is_from_a_sepp(request) {
        return None;
    }
    let list = header(request, discovery_header::REQUESTER_PLMN_LIST)?;
    let [plmn] = <[PlmnId; 1]>::try_from(serde_json::from_str::<Vec<_>>(list).ok()?).ok()?;
    Some(plmn)
}

fn check_instance(claimed: &str, shown: &str) -> Result<(), Refusal> {
    if same_nf_instance_id(claimed, shown) {
        return Ok(());
    }
    Err(Refusal::NotShown(format!(
        "{} is not the NF instance that sent the request",
        discovery_header::REQUESTER_NF_INSTANCE_ID
    )))
}

fn names_nf_type(shown: &[String], nf_type: &str) -> bool {
    let known = nf_type_from_str(nf_type);
    shown.iter().any(|t| {
        t.trim().eq_ignore_ascii_case(nf_type.trim())
            || (known.is_some() && nf_type_from_str(t) == known)
    })
}

/// Without any NF type shown, which only dev has, every one is accepted.
fn check_nf_type(claimed: &str, shown: &[String]) -> Result<(), Refusal> {
    if shown.is_empty() || names_nf_type(shown, claimed) {
        return Ok(());
    }
    Err(Refusal::NotShown(format!(
        "{} is not in the certificate of the NF that sent the request",
        discovery_header::REQUESTER_NF_TYPE
    )))
}

/// The start-up warning for an SCP that cannot verify CCAs itself, or `None` when
/// it can.
pub fn missing_trust_anchors_warning(production: bool, has_anchors: bool) -> Option<&'static str> {
    match (has_anchors, production) {
        (true, _) => None,
        (false, true) => Some(
            "scp.sbi.oauth2.cca_trust_anchors is not set: Model D requests that show the consumer \
             only by a client credentials assertion, as those relayed by another SCP or a SEPP do, will be \
             refused",
        ),
        (false, false) => Some(
            "scp.sbi.oauth2.cca_trust_anchors is not set: for a consumer without a client \
             certificate the NRF alone decides whether its client credentials assertion is valid; \
             access tokens for such consumers are not cached",
        ),
    }
}
