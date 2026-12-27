//! Delegated discovery: the SCP finds the producer for this NF (TS 23.501 Annex E, model D;
//! TS 29.500 §6.10.3). The NF says what it needs ([`Wanted`]) and gives neither an address
//! nor an access token.
//!
//! [`SCP_DISCOVERY_ENV`] switches it on. The requests go to the SCPs of
//! [`crate::scp::SCP_ENV`]. An NF asks [`delegates`] before it discovers a producer itself.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};

use crate::client::SbiClient;
use crate::constants::{custom_header, discovery_header};
use crate::error::{SbiError, SbiResult};
use crate::message::{SbiRequest, SbiResponse};
use crate::oauth::OAuth2Client;
use crate::types::{NfType, SbiServiceType};

/// `scp`: the SCP discovers and selects the producers. Not set, each NF does.
pub const SCP_DISCOVERY_ENV: &str = "NEXTGCORE_SBI_SCP_DISCOVERY";

/// What a producer can be selected by: the query parameters of the discovery that `nrfd`
/// filters by. It ignores any other, and the SCP would then take a wrong producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Factor {
    AccessType,
    DataSet,
    Dnn,
    Gpsi,
    GroupIdList,
    RequesterPlmnList,
    RoutingIndicator,
    Snssais,
    Supi,
    Tai,
    TargetNfInstanceId,
    TargetNfSetId,
    TargetPlmnList,
}

impl Factor {
    pub const ALL: [Self; 13] = [
        Self::AccessType,
        Self::DataSet,
        Self::Dnn,
        Self::Gpsi,
        Self::GroupIdList,
        Self::RequesterPlmnList,
        Self::RoutingIndicator,
        Self::Snssais,
        Self::Supi,
        Self::Tai,
        Self::TargetNfInstanceId,
        Self::TargetNfSetId,
        Self::TargetPlmnList,
    ];

    /// The name of the query parameter (TS 29.510 Table 6.2.3.2.3.1-1).
    pub fn name(self) -> &'static str {
        match self {
            Self::AccessType => "access-type",
            Self::DataSet => "data-set",
            Self::Dnn => "dnn",
            Self::Gpsi => "gpsi",
            Self::GroupIdList => "group-id-list",
            Self::RequesterPlmnList => "requester-plmn-list",
            Self::RoutingIndicator => "routing-indicator",
            Self::Snssais => "snssais",
            Self::Supi => "supi",
            Self::Tai => "tai",
            Self::TargetNfInstanceId => "target-nf-instance-id",
            Self::TargetNfSetId => "target-nf-set-id",
            Self::TargetPlmnList => "target-plmn-list",
        }
    }
}

/// The producer that an NF needs.
#[derive(Clone, PartialEq, Eq)]
pub struct Wanted {
    nf_type: NfType,
    service: SbiServiceType,
    factors: BTreeMap<Factor, String>,
}

/// Without the values: some name a subscriber.
impl fmt::Debug for Wanted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let factors: Vec<_> = self.factors.keys().map(|factor| factor.name()).collect();
        f.debug_struct("Wanted")
            .field("nf_type", &self.nf_type)
            .field("service", &self.service)
            .field("factors", &factors)
            .finish()
    }
}

impl Wanted {
    pub fn new(nf_type: NfType, service: SbiServiceType) -> Self {
        Self {
            nf_type,
            service,
            factors: BTreeMap::new(),
        }
    }

    /// `value` is as in the query of a discovery, JSON where the parameter is, before any
    /// percent-encoding. An empty one says nothing and is left out.
    pub fn with(mut self, factor: Factor, value: impl Into<String>) -> Self {
        let value = value.into();
        if !value.is_empty() {
            self.factors.insert(factor, value);
        }
        self
    }

    pub fn nf_type(&self) -> NfType {
        self.nf_type
    }

    /// A client for it. `oauth2` says who asks and signs for it; it requests no token.
    pub fn client(&self, oauth2: Option<Arc<OAuth2Client>>) -> SbiClient {
        let client = SbiClient::delegated(self.clone());
        match oauth2 {
            Some(oauth2) => client.with_oauth2(oauth2, self.nf_type),
            None => client,
        }
    }

    /// Put into `request` what the SCP needs to find the producer for `requester` (TS 29.500
    /// §6.10.3.2).
    pub(crate) fn describe(&self, request: &mut SbiRequest, requester: (NfType, &str)) {
        let path = crate::message::UriComponents::parse(&request.header.uri);
        let of_request = path
            .api_name
            .as_deref()
            .and_then(SbiServiceType::from_name)
            .filter(|service| *service != self.service);
        // The service of the request is the first one.
        let services: Vec<_> = of_request
            .iter()
            .chain([&self.service])
            .map(SbiServiceType::to_name)
            .collect();
        let (nf_type, id) = requester;
        let http = &mut request.http;
        http.set_header(discovery_header::TARGET_NF_TYPE, self.nf_type.to_str());
        http.set_header(discovery_header::SERVICE_NAMES, services.join(","));
        http.set_header(discovery_header::REQUESTER_NF_TYPE, nf_type.to_str());
        http.set_header(discovery_header::REQUESTER_NF_INSTANCE_ID, id);
        for (factor, value) in &self.factors {
            let name = format!("{}{}", discovery_header::PREFIX, factor.name());
            http.set_header(name, value.clone());
        }
    }
}

/// Where an NF sends the requests to a producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Producer {
    /// The NF found it.
    At(String, u16),
    /// The SCP finds it. Which one it was, the answer says.
    Delegated(Wanted),
}

impl Producer {
    /// A client for it.
    pub fn client(&self) -> SbiClient {
        match self {
            Self::At(host, port) => SbiClient::for_peer(host, *port),
            Self::Delegated(wanted) => wanted.client(None),
        }
    }

    /// Where the resource is that `response` tells of: at the producer that gave it. The client
    /// names that one in the answer when it is another than this: the one that the SCP chose, or
    /// that the client sent the request to because this one could not be reached. Any other
    /// producer does not have the resource.
    pub fn of_answer(&self, response: &SbiResponse) -> Self {
        let named = response.header.authority.as_ref().and_then(|authority| {
            crate::client::parse_connect_target(&format!("http://{authority}")).ok()
        });
        named.map_or_else(|| self.clone(), |at| Self::At(at.host, at.port))
    }
}

/// Why `response` is no answer of a producer: an SCP or a SEPP on the way made it, at `scp`
/// (TS 29.500 §6.10.8.2). `None` is an answer for the caller.
pub(crate) fn failure(response: &SbiResponse, scp: &str) -> Option<SbiError> {
    if response.status < 400 || !crate::scp::made_by_relay(response) {
        return None;
    }
    if let Some(error) = crate::scp::failure(response, scp, "the producer") {
        return Some(error);
    }
    let cause = crate::scp::cause(response).unwrap_or_default();
    let what = format!("{} {cause}, by the SCP {scp}", response.status);
    Some(match (response.status, cause.as_str()) {
        (400 | 404, "NF_DISCOVERY_FAILURE") => SbiError::NoProducer(what),
        (401 | 403, _) | (400, "ACCESS_TOKEN_DENIED" | "MISSING_ACCESS_TOKEN_INFO") => {
            SbiError::AuthorizationFailed(what)
        }
        (429 | 503, _) => SbiError::ServiceUnavailable(what),
        (500.., _) => SbiError::DiscoveryFailed(what),
        _ => SbiError::ClientError(what),
    })
}

tokio::task_local! {
    /// The producer that the last answer names, see [`sent_once`].
    static NAMED: Arc<Mutex<Option<String>>>;
}

/// Run `f`, whose delegated requests are sent to one producer each (TS 29.500 §5.2.3.3.13).
/// With its result the NF instance ID of the producer that the SCP selected for the last of
/// them, if the answer names it. An error does so too then (§6.10.3.4).
///
/// The requests of a task that `f` spawns do not count.
pub(crate) async fn sent_once<F: Future>(f: F) -> (F::Output, Option<String>) {
    let named = Arc::<Mutex<Option<String>>>::default();
    let output = NAMED.scope(named.clone(), Box::pin(f)).await;
    let named = named.lock().unwrap_or_else(|e| e.into_inner()).take();
    (output, named)
}

/// Keep the producer that `response` names for [`sent_once`], or none.
pub(crate) fn note_producer(response: Option<&SbiResponse>) {
    let _ = NAMED.try_with(|named| {
        let id = response.and_then(|response| response.http.producer_nf_instance_id());
        *named.lock().unwrap_or_else(|e| e.into_inner()) = id;
    });
}

/// Whether [`SCP_DISCOVERY_ENV`], here `value`, switches delegated discovery on.
fn parse(value: &str, scp_is_set: bool) -> Result<bool, String> {
    match value.trim() {
        "" => Ok(false),
        "scp" if scp_is_set => Ok(true),
        "scp" => Err(format!(
            "{SCP_DISCOVERY_ENV} needs an SCP, and {} is not set",
            crate::scp::SCP_ENV
        )),
        other => Err(format!("{SCP_DISCOVERY_ENV}: {other:?} is not \"scp\"")),
    }
}

fn from_env() -> &'static Result<bool, String> {
    static DELEGATES: OnceLock<Result<bool, String>> = OnceLock::new();
    DELEGATES.get_or_init(|| {
        let value = std::env::var(SCP_DISCOVERY_ENV).unwrap_or_default();
        parse(&value, crate::scp::configured().is_some())
    })
}

/// Whether this NF leaves the discovery to its SCP.
pub fn delegates() -> bool {
    matches!(from_env(), Ok(true))
}

/// Why this NF cannot start with its [`SCP_DISCOVERY_ENV`]. The NRF gives the SCP a token for
/// this NF only with an assertion that this NF signed, and the SCP refuses a request without
/// one, under `dev` too.
pub(crate) fn check_configured(nf_type: NfType) -> Result<(), String> {
    let delegates = from_env().clone()?;
    let relay_or_nrf = matches!(nf_type, NfType::Nrf | NfType::Scp | NfType::Sepp);
    if !delegates || relay_or_nrf {
        return Ok(());
    }
    crate::nf_instance_id::started_as(nf_type);
    match crate::oauth::cca_signing_key_default() {
        Some(_) => Ok(()),
        None => Err(format!(
            "{SCP_DISCOVERY_ENV} needs a key to sign client credentials assertions with, and {} \
             gives none",
            crate::oauth::CCA_SIGNING_KEY_FILE_ENV
        )),
    }
}

impl SbiClient {
    /// The requests of a client made with [`SbiClient::delegated`].
    ///
    /// The SCP requests the access token, reselects and holds back requests to an overloaded
    /// producer, so this NF does none of it (TS 29.500 §6.10.3.2, §6.10.11.2).
    pub(crate) async fn send_delegated(
        &self,
        wanted: &Wanted,
        mut request: SbiRequest,
    ) -> SbiResult<SbiResponse> {
        let uri = &request.header.uri;
        if !uri.starts_with('/') {
            return Err(SbiError::InvalidUri(format!(
                "{}: the SCP is to find the producer, so only a path is right",
                crate::log_redact::target_origin(uri)
            )));
        }
        let (nf_type, id) = self.requester().ok_or_else(|| {
            SbiError::ClientError("no NF type of its own to ask the SCP with".to_string())
        })?;
        self.stamp_request(&mut request);
        wanted.describe(&mut request, (nf_type, &id));
        let scope = crate::client::request_access_scope(&request);
        let http = &mut request.http;
        if http.get_header("Authorization").is_none() && !scope.is_empty() {
            http.set_header(custom_header::ACCESS_SCOPE, scope);
        }
        if let Some(cca) = self.cca_for(wanted.nf_type, &id) {
            http.set_header(custom_header::CLIENT_CREDENTIALS, cca);
        }
        if NAMED.try_with(|_| ()).is_ok() {
            http.set_header("3gpp-Sbi-Retry-Info", "no-retries");
            note_producer(None);
        }
        let scps = self.config().scps.as_deref().ok_or_else(|| {
            SbiError::ScpUnreachable(format!("{} is not set", crate::scp::SCP_ENV))
        })?;
        self.send_through(scps, &request, None, self.request_deadline())
            .await
    }
}

#[cfg(test)]
#[path = "delegated_tests.rs"]
mod tests;
