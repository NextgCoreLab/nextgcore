//! What a notification or callback request is, for its `3gpp-Sbi-Callback` header (#3445).
//!
//! An SCP or a SEPP knows from this header that a request is no service request (TS 29.500
//! §5.2.3.2.3, §6.10.7). An NF sends one with [`SbiClient::notify_json`], or builds it with
//! [`Callback::request`]; both ask for the type. `tests/callback_senders.rs` finds a sender
//! that uses neither.
//!
//! [`CallbackUri`] is where it goes (#3265): the URI that the consumer gave.
//!
//! [`SbiClient::notify_json`]: crate::client::SbiClient::notify_json

use crate::client::{parse_connect_target, SbiClientConfig};
use crate::message::SbiRequest;
use crate::security::{sbi_client_config_for_profile, SbiProfile, TlsPaths};
use crate::types::UriScheme;

/// A type of callback: a name of TS 29.500 Annex B, and the major version of its API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Callback {
    name: &'static str,
    major: u8,
}

const fn v1(name: &'static str) -> Callback {
    Callback { name, major: 1 }
}

const fn v2(name: &'static str) -> Callback {
    Callback { name, major: 2 }
}

/// The names that Table B-1 lists.
impl Callback {
    pub const NAMF_COMMUNICATION_AMF_STATUS_CHANGE: Self =
        v1("Namf_Communication_AMFStatusChangeNotify");
    pub const NAMF_EVENT_EXPOSURE: Self = v1("Namf_EventExposure_Notify");
    pub const NNRF_NF_STATUS: Self = v1("Nnrf_NFManagement_NFStatusNotify");
    pub const NNSSF_NSSAI_AVAILABILITY: Self = v1("Nnssf_NSSAIAvailability_Notification");
    /// The update and the request to terminate (TS 29.525 §4.2.4, §5.5.2, §5.5.3).
    pub const NPCF_UE_POLICY: Self = v1("Npcf_UEPolicyControl_UpdateNotify");
    pub const NUDM_SDM: Self = v2("Nudm_SDM_Notification");
    pub const NUDM_UECM_DEREGISTRATION: Self = v1("Nudm_UECM_DeregistrationNotification");
}

/// The names made by the rule under Table B-1: the API, and the callback in its OpenAPI
/// file.
impl Callback {
    pub const NAMF_COMMUNICATION_N1_MESSAGE: Self = v1("Namf_Communication_onN1MessageNotify");
    pub const NAMF_COMMUNICATION_N1N2_MESSAGE: Self = v1("Namf_Communication_onN1N2MessageNotify");
    pub const NAMF_COMMUNICATION_N1N2_TRANSFER_FAILURE: Self =
        v1("Namf_Communication_onN1N2TransferFailure");
    pub const NAMF_COMMUNICATION_N2_INFO: Self = v1("Namf_Communication_onN2InfoNotify");
    pub const NAMF_EVENT_EXPOSURE_SUBSCRIPTION_ID_CHANGE: Self =
        v1("Namf_EventExposure_onSubscriptionIdChangeEvtReport");
    pub const NAMF_LOCATION: Self = v1("Namf_Location_onUELocationNotification");
    pub const NAMF_MBS_BROADCAST_CONTEXT_STATUS: Self =
        v1("Namf_MBSBroadcast_contextStatusNotification");
    pub const NAMF_MBS_COMMUNICATION: Self = v1("Namf_MBSCommunication_notification");
    pub const NBSF_MANAGEMENT: Self = v1("Nbsf_Management_myNotification");
    pub const NBSF_MANAGEMENT_STALE_REGISTRATION: Self = v1("Nbsf_Management_StaleRegNotif");
    pub const NDCCF_ANALYTICS: Self = v1("Ndccf_DataManagement_dccfAnalyticsNotification");
    pub const NDCCF_DATA: Self = v1("Ndccf_DataManagement_dccfDataNotification");
    pub const NEASDF_DNS_CONTEXT: Self = v1("Neasdf_DNSContext_dnsContextNotification");
    pub const NLMF_LOCATION_EVENT: Self = v1("Nlmf_Location_EventNotify");
    pub const NMBSMF_MBS_SESSION_CONTEXT_STATUS: Self =
        v1("Nmbsmf_MBSSession_contextStatusNotification");
    pub const NMBSMF_MBS_SESSION_STATUS: Self = v1("Nmbsmf_MBSSession_statusNotification");
    pub const NNEF_EVENT_EXPOSURE: Self = v1("Nnef_EventExposure_myNotification");
    pub const NNSACF_EAC: Self = v1("Nnsacf_NSAC_eacNotification");
    pub const NNSACF_SLICE_EVENT: Self = v1("Nnsacf_SliceEventExposure_eventReport");
    pub const NNWDAF_EVENTS: Self = v1("Nnwdaf_EventsSubscription_myNotification");
    pub const NNWDAF_ML_MODEL_MONITOR: Self = v1("Nnwdaf_MLModelMonitor_myNotification");
    pub const NNWDAF_ML_MODEL_PROVISION: Self = v1("Nnwdaf_MLModelProvision_myNotification");
    pub const NNWDAF_ML_MODEL_TRAINING: Self = v1("Nnwdaf_MLModelTraining_myNotification");
    pub const NPCF_AM_POLICY_UPDATE: Self = v1("Npcf_AMPolicyControl_policyUpdateNotification");
    pub const NPCF_EVENT_EXPOSURE: Self = v1("Npcf_EventExposure_PcEventNotification");
    pub const NPCF_POLICY_AUTHORIZATION_EVENT: Self =
        v1("Npcf_PolicyAuthorization_eventNotification");
    pub const NPCF_POLICY_AUTHORIZATION_TERMINATION: Self =
        v1("Npcf_PolicyAuthorization_terminationRequest");
    pub const NPCF_SM_POLICY_TERMINATION: Self =
        v1("Npcf_SMPolicyControl_SmPolicyControlTerminationRequestNotification");
    pub const NPCF_SM_POLICY_UPDATE: Self = v1("Npcf_SMPolicyControl_SmPolicyUpdateNotification");
    /// TS 23.137 §7.3.2.4. It has no OpenAPI file yet, so this is the service operation.
    pub const NSENF_SENSING: Self = v1("Nsenf_SensingService_Notify");
    pub const NSMF_EVENT_EXPOSURE: Self = v1("Nsmf_EventExposure_myNotification");
    pub const NSMF_SM_CONTEXT_STATUS: Self = v1("Nsmf_PDUSession_smContextStatusNotification");
    pub const NTSCTSF_ASTI: Self = v1("Ntsctsf_ASTI_astiNotification");
    pub const NTSCTSF_QOS_TSC_EVENT: Self = v1("Ntsctsf_QoSandTSCAssistance_eventNotification");
    pub const NTSCTSF_TIME_SYNC_CAPABILITY: Self =
        v1("Ntsctsf_TimeSynchronization_subsEventNotification");
    pub const NTSCTSF_TIME_SYNC_CONFIG: Self =
        v1("Ntsctsf_TimeSynchronization_configEventNotification");
    pub const NUCMF_UE_CAPABILITY: Self = v1("Nucmf_UECapabilityManagement_myNotification");
    pub const NUDM_DATA_RESTORATION: Self = v1("Nudm_UECM_dataRestorationNotification");
    pub const NUDM_EE: Self = v1("Nudm_EE_eventOccurrenceNotification");
    pub const NUDR_APPLICATION_DATA: Self = v2("Nudr_DataRepository_applicationDataChangeNotif");
    pub const NUDR_DATA_RESTORATION: Self = v2("Nudr_DataRepository_restorationNotification");
    pub const NUDR_EXPOSURE_DATA: Self = v2("Nudr_DataRepository_exposureDataChangeNotification");
    pub const NUDR_GROUP_ID_MAP: Self = v1("Nudr_GroupIDmap_onGroupIdMapChange");
    pub const NUDR_POLICY_DATA: Self = v2("Nudr_DataRepository_policyDataChangeNotification");
    pub const NUDR_SUBSCRIPTION_DATA: Self = v2("Nudr_DataRepository_onDataChange");
    pub const NUDR_TRAFFIC_INFLUENCE_DATA: Self =
        v2("Nudr_DataRepository_trafficInfluenceDataChangeNotification");
}

impl Callback {
    /// The value of the header. The version is there from 2 on (TS 29.500 §6.10.7).
    pub fn header_value(self) -> String {
        match self.major {
            0 | 1 => self.name.to_string(),
            major => format!("{}; apiversion={major}", self.name),
        }
    }

    /// The POST of this callback to `path`, still without a body.
    pub fn request(self, path: impl Into<String>) -> SbiRequest {
        let mut request = SbiRequest::post(path);
        request.http.set_callback(self);
        request
    }
}

/// Why a callback URI is not used. The texts do not quote the URI: it can carry the token
/// of the consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackUriRefused {
    /// Not an absolute URI (TS 29.501 §4.4.3) of `http` or `https`, or one without a host.
    NotAbsolute,
    /// An `http` one under the production profile, where each hop is TLS (TS 33.501 §13.1.0).
    NotHttps,
}

impl CallbackUriRefused {
    /// The reason, for the `invalidParams` of an answer.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotAbsolute => "not an absolute http or https URI",
            Self::NotHttps => "not an https URI, which the production SBI profile requires",
        }
    }
}

impl std::fmt::Display for CallbackUriRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// The callback URI of a consumer, once it is known that this NF can send to it (#3265).
///
/// `http` and `https` name different origins, and only `https` is a secured connection
/// (RFC 9110 §4.2.1, §4.2.2), so the scheme of the URI decides on TLS. Under the production
/// profile there is no value for an `http` URI: a subscription with one is refused, and
/// nothing is sent to it.
#[derive(Clone, PartialEq, Eq)]
pub struct CallbackUri {
    scheme: UriScheme,
    host: String,
    port: u16,
    path: String,
}

/// Without the path, which can carry the token of the consumer.
impl std::fmt::Debug for CallbackUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CallbackUri({})", self.origin())
    }
}

impl CallbackUri {
    /// `uri` under the SBI profile of this NF.
    pub fn new(uri: &str) -> Result<Self, CallbackUriRefused> {
        Self::under(uri, SbiProfile::resolve())
    }

    /// `uri` under `profile`.
    pub fn under(uri: &str, profile: SbiProfile) -> Result<Self, CallbackUriRefused> {
        let target = parse_connect_target(uri).map_err(|_| CallbackUriRefused::NotAbsolute)?;
        if profile.is_production() && target.scheme != UriScheme::Https {
            return Err(CallbackUriRefused::NotHttps);
        }
        let rest = uri.split_once("://").map_or("", |(_, rest)| rest);
        let rest = rest.split('#').next().unwrap_or_default();
        let path = match rest.find(['/', '?']) {
            Some(at) if rest[at..].starts_with('?') => format!("/{}", &rest[at..]),
            Some(at) => rest[at..].to_string(),
            None => "/".to_string(),
        };
        Ok(Self {
            scheme: target.scheme,
            host: target.host,
            port: target.port,
            path,
        })
    }

    /// The path and the query, for the request line. `/` when the URI names only a host.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// `scheme://host:port`, which carries no token.
    pub fn origin(&self) -> String {
        let authority = crate::uri_encode::uri_authority(&self.host, self.port);
        format!("{}://{authority}", self.scheme)
    }

    pub(crate) fn scheme(&self) -> UriScheme {
        self.scheme
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// The same path at another address of the consumer (TS 29.500 §6.5.3.2).
    pub(crate) fn moved(&self, scheme: UriScheme, host: String, port: u16) -> Self {
        Self {
            scheme,
            host,
            port,
            path: self.path.clone(),
        }
    }

    pub(crate) fn without_path(mut self) -> Self {
        self.path = "/".to_string();
        self
    }

    /// The configuration of a client for it: `https` with the certificates of this NF,
    /// `http` in clear. The requests go through the SCP, if there is one.
    pub fn client_config(&self) -> SbiClientConfig {
        let mut config = self.direct_client_config();
        config.scps = crate::scp::configured();
        config
    }

    /// [`Self::client_config`] without an SCP, for a consumer that takes the notification by the
    /// certificate of this NF.
    pub fn direct_client_config(&self) -> SbiClientConfig {
        self.direct_config(SbiProfile::resolve(), TlsPaths::from_env())
    }

    /// The dev profile needs no certificates, so there it uses the files that exist.
    fn direct_config(&self, profile: SbiProfile, paths: TlsPaths) -> SbiClientConfig {
        let mut config = sbi_client_config_for_profile(&self.host, self.port, SbiProfile::Dev);
        if self.scheme != UriScheme::Https {
            return config;
        }
        config = config.with_https();
        let usable =
            |path: &String| profile.is_production() || std::path::Path::new(path).is_file();
        config.ca_cert = Some(paths.ca_cert).filter(usable);
        let pair = paths.client_cert.filter(usable);
        if let Some((cert, key)) = pair.zip(paths.client_key.filter(usable)) {
            config.client_cert = Some(cert);
            config.client_key = Some(key);
        }
        config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILES: [SbiProfile; 2] = [SbiProfile::Dev, SbiProfile::Production];

    #[test]
    fn a_callback_uri_is_absolute_and_https_in_production_3265() {
        for profile in PROFILES {
            let at = |uri: &str| CallbackUri::under(uri, profile);
            let https = at("https://amf.example/cb/1?a=b#c").unwrap();
            assert_eq!(https.origin(), "https://amf.example:443");
            assert_eq!(https.path(), "/cb/1?a=b");
            assert_eq!(at("https://[2001:db8::1]:8443?a").unwrap().path(), "/?a");
            assert_eq!(at("https://amf").unwrap().path(), "/");
            for uri in ["", "/cb", "amf:80/cb", "ftp://amf/cb", "https://:443/cb"] {
                assert_eq!(at(uri), Err(CallbackUriRefused::NotAbsolute), "{uri}");
            }
        }
        let http = "http://amf.example/cb";
        let dev = CallbackUri::under(http, SbiProfile::Dev).unwrap();
        assert_eq!(dev.origin(), "http://amf.example:80");
        let production = CallbackUri::under(http, SbiProfile::Production);
        assert_eq!(production, Err(CallbackUriRefused::NotHttps));
    }

    #[test]
    fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
        let here = tempfile::NamedTempFile::new().unwrap();
        let here = here.path().to_str().unwrap();
        let paths = |cert: &str| TlsPaths {
            ca_cert: here.to_string(),
            client_cert: Some(cert.to_string()),
            client_key: Some(here.to_string()),
            ..TlsPaths::default()
        };
        let missing = "/nonexistent/client.crt";
        for profile in PROFILES {
            let uri = CallbackUri::under("https://amf:8443/cb", profile).unwrap();
            let config = uri.direct_config(profile, paths(here));
            assert_eq!(config.scheme, UriScheme::Https);
            assert_eq!((config.host.as_str(), config.port), ("amf", 8443));
            assert_eq!(config.ca_cert.as_deref(), Some(here));
            assert_eq!(config.client_cert.as_deref(), Some(here));
            assert_eq!(config.client_key.as_deref(), Some(here));

            // Only the dev profile goes on without a certificate.
            let config = uri.direct_config(profile, paths(missing));
            let production = profile.is_production();
            assert_eq!(config.client_cert.is_some(), production);
            assert_eq!(config.client_key.is_some(), production);
        }
        let uri = CallbackUri::under("http://amf:8080/cb", SbiProfile::Dev).unwrap();
        let config = uri.direct_config(SbiProfile::Dev, paths(here));
        assert_eq!(config.scheme, UriScheme::Http);
        assert_eq!(config.ca_cert, None);
    }

    #[test]
    fn a_callback_uri_shows_no_token_3265() {
        let uri = CallbackUri::under("https://amf/cb/secret", SbiProfile::Dev).unwrap();
        assert_eq!(format!("{uri:?}"), "CallbackUri(https://amf:443)");
    }

    #[test]
    fn the_header_has_the_version_only_above_one_3445() {
        let value = |callback: Callback| {
            let request = callback.request("/cb/7");
            assert_eq!(request.header.method, "POST");
            assert_eq!(request.header.uri, "/cb/7");
            request.http.get_header("3gpp-Sbi-Callback").cloned()
        };
        // The examples of TS 29.500 §5.2.3.2.3.
        assert_eq!(
            value(Callback::NNRF_NF_STATUS).as_deref(),
            Some("Nnrf_NFManagement_NFStatusNotify")
        );
        assert_eq!(
            value(Callback::NUDM_SDM).as_deref(),
            Some("Nudm_SDM_Notification; apiversion=2")
        );
    }
}
