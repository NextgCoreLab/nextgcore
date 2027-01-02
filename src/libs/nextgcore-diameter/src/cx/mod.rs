//! Cx Interface - I-CSCF/S-CSCF <-> HSS (3GPP TS 29.228/29.229)
//!
//! The Cx interface is used for IMS Registration:
//! - User-Authorization-Request/Answer (UAR/UAA)
//! - Multimedia-Auth-Request/Answer (MAR/MAA)
//! - Server-Assignment-Request/Answer (SAR/SAA)
//! - Location-Info-Request/Answer (LIR/LIA)
//! - Registration-Termination-Request/Answer (RTR/RTA)
//! - Push-Profile-Request/Answer (PPR/PPA)

use crate::avp::{find_vendor_avp, Avp, AvpData};
use crate::common::avp_code;
use crate::message::DiameterMessage;
use crate::NEXTGCORE_3GPP_VENDOR_ID;

/// Cx Application ID (3GPP TS 29.229)
pub const CX_APPLICATION_ID: u32 = 16777216;

/// Cx Command Codes
pub mod cmd {
    /// User-Authorization-Request/Answer
    pub const USER_AUTHORIZATION: u32 = 300;
    /// Server-Assignment-Request/Answer
    pub const SERVER_ASSIGNMENT: u32 = 301;
    /// Location-Info-Request/Answer
    pub const LOCATION_INFO: u32 = 302;
    /// Multimedia-Auth-Request/Answer
    pub const MULTIMEDIA_AUTH: u32 = 303;
    /// Registration-Termination-Request/Answer
    pub const REGISTRATION_TERMINATION: u32 = 304;
    /// Push-Profile-Request/Answer
    pub const PUSH_PROFILE: u32 = 305;
}

/// Cx AVP Codes
pub mod avp {
    /// Public-Identity
    pub const PUBLIC_IDENTITY: u32 = 601;
    /// Server-Name
    pub const SERVER_NAME: u32 = 602;
    /// Server-Capabilities
    pub const SERVER_CAPABILITIES: u32 = 603;
    /// SIP-Number-Auth-Items
    pub const SIP_NUMBER_AUTH_ITEMS: u32 = 607;
    /// SIP-Item-Number
    pub const SIP_ITEM_NUMBER: u32 = 613;
    /// SIP-Auth-Data-Item
    pub const SIP_AUTH_DATA_ITEM: u32 = 612;
    /// SIP-Authentication-Scheme
    pub const SIP_AUTHENTICATION_SCHEME: u32 = 608;
    /// SIP-Authenticate
    pub const SIP_AUTHENTICATE: u32 = 609;
    /// SIP-Authorization
    pub const SIP_AUTHORIZATION: u32 = 610;
    /// Confidentiality-Key
    pub const CONFIDENTIALITY_KEY: u32 = 625;
    /// Integrity-Key
    pub const INTEGRITY_KEY: u32 = 626;
    /// Server-Assignment-Type
    pub const SERVER_ASSIGNMENT_TYPE: u32 = 614;
    /// User-Data-Already-Available
    pub const USER_DATA_ALREADY_AVAILABLE: u32 = 624;
    /// User-Data
    pub const USER_DATA: u32 = 606;
    /// Charging-Information
    pub const CHARGING_INFORMATION: u32 = 618;
    /// Primary-Event-Charging-Function-Name
    pub const PRIMARY_EVENT_CHARGING_FUNCTION_NAME: u32 = 619;
    /// Secondary-Event-Charging-Function-Name
    pub const SECONDARY_EVENT_CHARGING_FUNCTION_NAME: u32 = 620;
    /// Primary-Charging-Collection-Function-Name
    pub const PRIMARY_CHARGING_COLLECTION_FUNCTION_NAME: u32 = 621;
    /// Secondary-Charging-Collection-Function-Name
    pub const SECONDARY_CHARGING_COLLECTION_FUNCTION_NAME: u32 = 622;
    /// Visited-Network-Identifier
    pub const VISITED_NETWORK_IDENTIFIER: u32 = 600;
    /// User-Authorization-Type
    pub const USER_AUTHORIZATION_TYPE: u32 = 623;
    /// Deregistration-Reason
    pub const DEREGISTRATION_REASON: u32 = 615;
    /// Reason-Code
    pub const REASON_CODE: u32 = 616;
    /// Reason-Info
    pub const REASON_INFO: u32 = 617;
    /// Associated-Identities
    pub const ASSOCIATED_IDENTITIES: u32 = 632;
    /// Originating-Request
    pub const ORIGINATING_REQUEST: u32 = 633;
    /// Wildcarded-Public-Identity
    pub const WILDCARDED_PUBLIC_IDENTITY: u32 = 634;
}

/// Authentication schemes
pub mod auth_scheme {
    pub const IMS_AKA: &str = "Digest-AKAv1-MD5";
    pub const SIP_DIGEST: &str = "SIP Digest";
    pub const NASS_BUNDLED: &str = "NASS-Bundled";
    pub const GPRS_IMS_BUNDLED: &str = "Early-IMS-Security";
    pub const UNKNOWN: &str = "Unknown";
}

/// Server-Assignment-Type values
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ServerAssignmentType {
    NoAssignment = 0,
    Registration = 1,
    ReRegistration = 2,
    UnregisteredUser = 3,
    TimeoutDeregistration = 4,
    UserDeregistration = 5,
    TimeoutDeregistrationStoreServerName = 6,
    UserDeregistrationStoreServerName = 7,
    AdministrativeDeregistration = 8,
    AuthenticationFailure = 9,
    AuthenticationTimeout = 10,
    DeregistrationTooMuchData = 11,
    AaaUserDataRequest = 12,
    PgwUpdate = 13,
    Restoration = 14,
}

impl ServerAssignmentType {
    /// The values of Cx (TS 29.229 §6.3.15). 12 to 14 are for SWx only.
    fn of_cx(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::NoAssignment,
            1 => Self::Registration,
            2 => Self::ReRegistration,
            3 => Self::UnregisteredUser,
            4 => Self::TimeoutDeregistration,
            5 => Self::UserDeregistration,
            6 => Self::TimeoutDeregistrationStoreServerName,
            7 => Self::UserDeregistrationStoreServerName,
            8 => Self::AdministrativeDeregistration,
            9 => Self::AuthenticationFailure,
            10 => Self::AuthenticationTimeout,
            11 => Self::DeregistrationTooMuchData,
            _ => return None,
        })
    }

    pub fn is_deregistration(self) -> bool {
        matches!(
            self,
            Self::TimeoutDeregistration
                | Self::UserDeregistration
                | Self::TimeoutDeregistrationStoreServerName
                | Self::UserDeregistrationStoreServerName
                | Self::AdministrativeDeregistration
                | Self::DeregistrationTooMuchData
        )
    }
}

/// User-Data-Already-Available values
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum UserDataAlreadyAvailable {
    NotAvailable = 0,
    AlreadyAvailable = 1,
}

/// Cx Experimental Result Codes
pub mod exp_result {
    /// First Registration
    pub const FIRST_REGISTRATION: u32 = 2001;
    /// Subsequent Registration
    pub const SUBSEQUENT_REGISTRATION: u32 = 2002;
    /// Unregistered Service
    pub const UNREGISTERED_SERVICE: u32 = 2003;
    /// Server Name Not Stored
    pub const SERVER_NAME_NOT_STORED: u32 = 2004;
    /// Error: User Unknown
    pub const ERROR_USER_UNKNOWN: u32 = 5001;
    /// Error: Identities Don't Match
    pub const ERROR_IDENTITIES_DONT_MATCH: u32 = 5002;
    /// Error: Identity Not Registered
    pub const ERROR_IDENTITY_NOT_REGISTERED: u32 = 5003;
    /// Error: Roaming Not Allowed
    pub const ERROR_ROAMING_NOT_ALLOWED: u32 = 5004;
    /// Error: Identity Already Registered
    pub const ERROR_IDENTITY_ALREADY_REGISTERED: u32 = 5005;
    /// Error: Auth Scheme Not Supported
    pub const ERROR_AUTH_SCHEME_NOT_SUPPORTED: u32 = 5006;
    /// Error: In Assignment Type
    pub const ERROR_IN_ASSIGNMENT_TYPE: u32 = 5007;
    /// Error: Too Much Data
    pub const ERROR_TOO_MUCH_DATA: u32 = 5008;
    /// Error: Not Supported User Data
    pub const ERROR_NOT_SUPPORTED_USER_DATA: u32 = 5009;
    /// Error: Feature Unsupported
    pub const ERROR_FEATURE_UNSUPPORTED: u32 = 5011;
    /// Error: Serving Node Feature Unsupported
    pub const ERROR_SERVING_NODE_FEATURE_UNSUPPORTED: u32 = 5012;
}

/// XML element strings for IMS subscription data
pub mod xml {
    pub const VERSION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
    pub const IMS_SUBSCRIPTION_S: &str = "<IMSSubscription>";
    pub const IMS_SUBSCRIPTION_E: &str = "</IMSSubscription>";
    pub const PRIVATE_ID_S: &str = "<PrivateID>";
    pub const PRIVATE_ID_E: &str = "</PrivateID>";
    pub const SERVICE_PROFILE_S: &str = "<ServiceProfile>";
    pub const SERVICE_PROFILE_E: &str = "</ServiceProfile>";
    pub const PUBLIC_ID_S: &str = "<PublicIdentity>";
    pub const PUBLIC_ID_E: &str = "</PublicIdentity>";
    pub const BARRING_INDICATION_S: &str = "<BarringIndication>";
    pub const BARRING_INDICATION_E: &str = "</BarringIndication>";
    pub const IDENTITY_S: &str = "<Identity>";
    pub const IDENTITY_E: &str = "</Identity>";
    pub const IDENTITY_TYPE_S: &str = "<IdentityType>";
    pub const IDENTITY_TYPE_E: &str = "</IdentityType>";
    pub const WILDCARDED_PSI_S: &str = "<WildcardedPSI>";
    pub const WILDCARDED_PSI_E: &str = "</WildcardedPSI>";
    pub const DISPLAY_NAME_S: &str = "<DisplayName>";
    pub const DISPLAY_NAME_E: &str = "</DisplayName>";
    pub const IFC_S: &str = "<InitialFilterCriteria>";
    pub const IFC_E: &str = "</InitialFilterCriteria>";
    pub const PRIORITY_S: &str = "<Priority>";
    pub const PRIORITY_E: &str = "</Priority>";
    pub const TP_S: &str = "<TriggerPoint>";
    pub const TP_E: &str = "</TriggerPoint>";
    pub const CNF_S: &str = "<ConditionTypeCNF>";
    pub const CNF_E: &str = "</ConditionTypeCNF>";
    pub const SPT_S: &str = "<SPT>";
    pub const SPT_E: &str = "</SPT>";
    pub const CONDITION_NEGATED_S: &str = "<ConditionNegated>";
    pub const CONDITION_NEGATED_E: &str = "</ConditionNegated>";
    pub const GROUP_S: &str = "<Group>";
    pub const GROUP_E: &str = "</Group>";
    pub const REQ_URI_S: &str = "<RequestURI>";
    pub const REQ_URI_E: &str = "</RequestURI>";
    pub const METHOD_S: &str = "<Method>";
    pub const METHOD_E: &str = "</Method>";
    pub const SIP_HDR_S: &str = "<SIPHeader>";
    pub const SIP_HDR_E: &str = "</SIPHeader>";
    pub const SESSION_CASE_S: &str = "<SessionCase>";
    pub const SESSION_CASE_E: &str = "</SessionCase>";
    pub const SESSION_DESC_S: &str = "<SessionDescription>";
    pub const SESSION_DESC_E: &str = "</SessionDescription>";
    pub const REGISTRATION_TYPE_S: &str = "<RegistrationType>";
    pub const REGISTRATION_TYPE_E: &str = "</RegistrationType>";
    pub const HEADER_S: &str = "<Header>";
    pub const HEADER_E: &str = "</Header>";
    pub const CONTENT_S: &str = "<Content>";
    pub const CONTENT_E: &str = "</Content>";
    pub const LINE_S: &str = "<Line>";
    pub const LINE_E: &str = "</Line>";
    pub const APP_SERVER_S: &str = "<ApplicationServer>";
    pub const APP_SERVER_E: &str = "</ApplicationServer>";
    pub const SERVER_NAME_S: &str = "<ServerName>";
    pub const SERVER_NAME_E: &str = "</ServerName>";
    pub const DEFAULT_HANDLING_S: &str = "<DefaultHandling>";
    pub const DEFAULT_HANDLING_E: &str = "</DefaultHandling>";
    pub const SERVICE_INFO_S: &str = "<ServiceInfo>";
    pub const SERVICE_INFO_E: &str = "</ServiceInfo>";
    pub const INCLUDE_REGISTER_REQUEST: &str = "<IncludeRegisterRequest/>";
    pub const INCLUDE_REGISTER_RESPONSE: &str = "<IncludeRegisterResponse/>";
    pub const PROFILE_PART_IND_S: &str = "<ProfilePartIndicator>";
    pub const PROFILE_PART_IND_E: &str = "</ProfilePartIndicator>";
    pub const CN_SERVICES_AUTH_S: &str = "<CoreNetworkServicesAuthorization>";
    pub const CN_SERVICES_AUTH_E: &str = "</CoreNetworkServicesAuthorization>";
    pub const SUBS_MEDIA_PROFILE_ID_S: &str = "<SubscribedMediaProfileId>";
    pub const SUBS_MEDIA_PROFILE_ID_E: &str = "</SubscribedMediaProfileId>";
    pub const SHARED_IFC_SET_ID_S: &str = "<SharedIFCSetID>";
    pub const SHARED_IFC_SET_ID_E: &str = "</SharedIFCSetID>";
    pub const EXTENSION_S: &str = "<Extension>";
    pub const EXTENSION_E: &str = "</Extension>";
}

/// Create a User-Authorization-Request (UAR)
pub fn create_uar(
    session_id: &str,
    origin_host: &str,
    origin_realm: &str,
    destination_realm: &str,
    public_identity: &str,
    visited_network_id: &str,
) -> DiameterMessage {
    let mut msg = DiameterMessage::new_request(cmd::USER_AUTHORIZATION, CX_APPLICATION_ID);

    // Session-Id
    msg.add_avp(Avp::mandatory(
        avp_code::SESSION_ID,
        AvpData::Utf8String(session_id.to_string()),
    ));

    // Origin-Host
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_HOST,
        AvpData::DiameterIdentity(origin_host.to_string()),
    ));

    // Origin-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_REALM,
        AvpData::DiameterIdentity(origin_realm.to_string()),
    ));

    // Destination-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::DESTINATION_REALM,
        AvpData::DiameterIdentity(destination_realm.to_string()),
    ));

    // Vendor-Specific-Application-Id
    let vsai = vec![
        Avp::mandatory(
            avp_code::VENDOR_ID,
            AvpData::Unsigned32(NEXTGCORE_3GPP_VENDOR_ID),
        ),
        Avp::mandatory(
            avp_code::AUTH_APPLICATION_ID,
            AvpData::Unsigned32(CX_APPLICATION_ID),
        ),
    ];
    msg.add_avp(Avp::mandatory(
        avp_code::VENDOR_SPECIFIC_APPLICATION_ID,
        AvpData::Grouped(vsai),
    ));

    // Auth-Session-State (NO_STATE_MAINTAINED)
    msg.add_avp(Avp::mandatory(
        avp_code::AUTH_SESSION_STATE,
        AvpData::Enumerated(1),
    ));

    // Public-Identity
    msg.add_avp(Avp::vendor_mandatory(
        avp::PUBLIC_IDENTITY,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(public_identity.to_string()),
    ));

    // Visited-Network-Identifier
    msg.add_avp(Avp::vendor_mandatory(
        avp::VISITED_NETWORK_IDENTIFIER,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::OctetString(bytes::Bytes::copy_from_slice(visited_network_id.as_bytes())),
    ));

    msg
}

/// Create a Multimedia-Auth-Request (MAR)
pub fn create_mar(
    session_id: &str,
    origin_host: &str,
    origin_realm: &str,
    destination_realm: &str,
    public_identity: &str,
    user_name: &str,
    num_auth_items: u32,
    auth_scheme: &str,
) -> DiameterMessage {
    let mut msg = DiameterMessage::new_request(cmd::MULTIMEDIA_AUTH, CX_APPLICATION_ID);

    // Session-Id
    msg.add_avp(Avp::mandatory(
        avp_code::SESSION_ID,
        AvpData::Utf8String(session_id.to_string()),
    ));

    // Origin-Host
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_HOST,
        AvpData::DiameterIdentity(origin_host.to_string()),
    ));

    // Origin-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_REALM,
        AvpData::DiameterIdentity(origin_realm.to_string()),
    ));

    // Destination-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::DESTINATION_REALM,
        AvpData::DiameterIdentity(destination_realm.to_string()),
    ));

    // Vendor-Specific-Application-Id
    let vsai = vec![
        Avp::mandatory(
            avp_code::VENDOR_ID,
            AvpData::Unsigned32(NEXTGCORE_3GPP_VENDOR_ID),
        ),
        Avp::mandatory(
            avp_code::AUTH_APPLICATION_ID,
            AvpData::Unsigned32(CX_APPLICATION_ID),
        ),
    ];
    msg.add_avp(Avp::mandatory(
        avp_code::VENDOR_SPECIFIC_APPLICATION_ID,
        AvpData::Grouped(vsai),
    ));

    // Auth-Session-State (NO_STATE_MAINTAINED)
    msg.add_avp(Avp::mandatory(
        avp_code::AUTH_SESSION_STATE,
        AvpData::Enumerated(1),
    ));

    // User-Name
    msg.add_avp(Avp::mandatory(
        avp_code::USER_NAME,
        AvpData::Utf8String(user_name.to_string()),
    ));

    // Public-Identity
    msg.add_avp(Avp::vendor_mandatory(
        avp::PUBLIC_IDENTITY,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(public_identity.to_string()),
    ));

    // SIP-Number-Auth-Items
    msg.add_avp(Avp::vendor_mandatory(
        avp::SIP_NUMBER_AUTH_ITEMS,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Unsigned32(num_auth_items),
    ));

    // SIP-Auth-Data-Item
    let auth_data = vec![Avp::vendor_mandatory(
        avp::SIP_AUTHENTICATION_SCHEME,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(auth_scheme.to_string()),
    )];
    msg.add_avp(Avp::vendor_mandatory(
        avp::SIP_AUTH_DATA_ITEM,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Grouped(auth_data),
    ));

    // Server-Name
    msg.add_avp(Avp::vendor_mandatory(
        avp::SERVER_NAME,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(format!("sip:{origin_host}")),
    ));

    msg
}

/// Create a Server-Assignment-Request (SAR)
pub fn create_sar(
    session_id: &str,
    origin_host: &str,
    origin_realm: &str,
    destination_realm: &str,
    public_identity: &str,
    server_name: &str,
    assignment_type: ServerAssignmentType,
) -> DiameterMessage {
    let mut msg = DiameterMessage::new_request(cmd::SERVER_ASSIGNMENT, CX_APPLICATION_ID);

    // Session-Id
    msg.add_avp(Avp::mandatory(
        avp_code::SESSION_ID,
        AvpData::Utf8String(session_id.to_string()),
    ));

    // Origin-Host
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_HOST,
        AvpData::DiameterIdentity(origin_host.to_string()),
    ));

    // Origin-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_REALM,
        AvpData::DiameterIdentity(origin_realm.to_string()),
    ));

    // Destination-Realm
    msg.add_avp(Avp::mandatory(
        avp_code::DESTINATION_REALM,
        AvpData::DiameterIdentity(destination_realm.to_string()),
    ));

    // Vendor-Specific-Application-Id
    let vsai = vec![
        Avp::mandatory(
            avp_code::VENDOR_ID,
            AvpData::Unsigned32(NEXTGCORE_3GPP_VENDOR_ID),
        ),
        Avp::mandatory(
            avp_code::AUTH_APPLICATION_ID,
            AvpData::Unsigned32(CX_APPLICATION_ID),
        ),
    ];
    msg.add_avp(Avp::mandatory(
        avp_code::VENDOR_SPECIFIC_APPLICATION_ID,
        AvpData::Grouped(vsai),
    ));

    // Auth-Session-State (NO_STATE_MAINTAINED)
    msg.add_avp(Avp::mandatory(
        avp_code::AUTH_SESSION_STATE,
        AvpData::Enumerated(1),
    ));

    // Public-Identity
    msg.add_avp(Avp::vendor_mandatory(
        avp::PUBLIC_IDENTITY,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(public_identity.to_string()),
    ));

    // Server-Name
    msg.add_avp(Avp::vendor_mandatory(
        avp::SERVER_NAME,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Utf8String(server_name.to_string()),
    ));

    // Server-Assignment-Type
    msg.add_avp(Avp::vendor_mandatory(
        avp::SERVER_ASSIGNMENT_TYPE,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Enumerated(assignment_type as i32),
    ));

    // User-Data-Already-Available
    msg.add_avp(Avp::vendor_mandatory(
        avp::USER_DATA_ALREADY_AVAILABLE,
        NEXTGCORE_3GPP_VENDOR_ID,
        AvpData::Enumerated(UserDataAlreadyAvailable::NotAvailable as i32),
    ));

    msg
}

/// A Cx request that cannot be taken as it is (RFC 6733 §7.1.5), with the AVP for
/// Failed-AVP. `Debug` shows the code of that AVP and not its value.
pub struct BadRequest {
    pub result_code: u32,
    pub failed: Box<Avp>,
}

impl std::fmt::Debug for BadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            result_code,
            failed,
        } = self;
        write!(f, "BadRequest({result_code}, AVP {})", failed.code)
    }
}

impl BadRequest {
    fn missing(failed: Avp) -> Self {
        Self::new(MISSING_AVP, failed)
    }

    fn new(result_code: u32, failed: Avp) -> Self {
        let failed = Box::new(failed);
        Self {
            result_code,
            failed,
        }
    }
}

const INVALID_AVP_VALUE: u32 = 5004;
const MISSING_AVP: u32 = 5005;
const AVP_OCCURS_TOO_MANY_TIMES: u32 = 5009;
const INVALID_AVP_LENGTH: u32 = 5014;

/// The AVP of a request, or the refusal that it is missing. `zeroes` is the smallest value
/// of its type, for Failed-AVP.
fn wanted(msg: &DiameterMessage, code: u32, zeroes: usize) -> Result<&Avp, BadRequest> {
    msg.find_vendor_avp(code, NEXTGCORE_3GPP_VENDOR_ID)
        .ok_or_else(|| {
            let zeroes = AvpData::OctetString(vec![0; zeroes].into());
            BadRequest::missing(vendor(code, zeroes))
        })
}

fn text(avp: &Avp) -> Result<String, BadRequest> {
    match avp.as_utf8_string() {
        Some(text) if !text.is_empty() => Ok(text.to_string()),
        _ => Err(BadRequest::new(INVALID_AVP_VALUE, avp.clone())),
    }
}

fn number(avp: &Avp) -> Result<u32, BadRequest> {
    avp.as_u32()
        .filter(|_| avp.as_octet_string().is_none_or(|data| data.len() == 4))
        .ok_or_else(|| BadRequest::new(INVALID_AVP_LENGTH, avp.clone()))
}

fn user_name(msg: &DiameterMessage) -> Result<String, BadRequest> {
    let Some(avp) = msg.find_avp(avp_code::USER_NAME) else {
        let empty = AvpData::Utf8String(String::new());
        return Err(BadRequest::missing(Avp::mandatory(
            avp_code::USER_NAME,
            empty,
        )));
    };
    text(avp)
}

fn vendor(code: u32, data: AvpData) -> Avp {
    Avp::vendor_mandatory(code, NEXTGCORE_3GPP_VENDOR_ID, data)
}

/// User-Authorization-Type (TS 29.229 §6.3.24)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAuthorizationType {
    Registration,
    DeRegistration,
    RegistrationAndCapabilities,
}

/// What the HSS reads of a UAR (TS 29.229 §6.1.1). No `Debug`: it has the identities.
pub struct UserAuthorizationRequest {
    pub user_name: String,
    pub public_identity: String,
    pub authorization_type: UserAuthorizationType,
}

impl UserAuthorizationRequest {
    pub fn read(msg: &DiameterMessage) -> Result<Self, BadRequest> {
        let user_name = user_name(msg)?;
        let public_identity = text(wanted(msg, avp::PUBLIC_IDENTITY, 0)?)?;
        wanted(msg, avp::VISITED_NETWORK_IDENTIFIER, 0)?;
        let given = msg.find_vendor_avp(avp::USER_AUTHORIZATION_TYPE, NEXTGCORE_3GPP_VENDOR_ID);
        let authorization_type = match given {
            None => UserAuthorizationType::Registration,
            Some(avp) => match number(avp)? {
                0 => UserAuthorizationType::Registration,
                1 => UserAuthorizationType::DeRegistration,
                2 => UserAuthorizationType::RegistrationAndCapabilities,
                _ => return Err(BadRequest::new(INVALID_AVP_VALUE, avp.clone())),
            },
        };
        Ok(Self {
            user_name,
            public_identity,
            authorization_type,
        })
    }
}

/// RAND and AUTS of a failed synchronisation (TS 29.229 §6.3.11).
pub type Resynchronisation = ([u8; 16], [u8; 14]);

/// What the HSS reads of a MAR (TS 29.229 §6.1.7). No `Debug`: it has the identities.
pub struct MultimediaAuthRequest {
    pub user_name: String,
    pub public_identity: String,
    pub server_name: String,
    /// At least 1.
    pub number_of_items: u32,
    pub scheme: String,
    pub resynchronisation: Option<Resynchronisation>,
}

impl MultimediaAuthRequest {
    pub fn read(msg: &DiameterMessage) -> Result<Self, BadRequest> {
        let user_name = user_name(msg)?;
        let public_identity = text(wanted(msg, avp::PUBLIC_IDENTITY, 0)?)?;

        let count = wanted(msg, avp::SIP_NUMBER_AUTH_ITEMS, 4)?;
        let number_of_items = number(count)?;
        if number_of_items == 0 {
            return Err(BadRequest::new(INVALID_AVP_VALUE, count.clone()));
        }

        let item = wanted(msg, avp::SIP_AUTH_DATA_ITEM, 0)?;
        let parts = item
            .parse_grouped()
            .map_err(|_| BadRequest::new(INVALID_AVP_VALUE, item.clone()))?;
        let part = |code| find_vendor_avp(&parts, code, NEXTGCORE_3GPP_VENDOR_ID);
        let scheme = part(avp::SIP_AUTHENTICATION_SCHEME).ok_or_else(|| {
            let empty = AvpData::Utf8String(String::new());
            BadRequest::missing(vendor(avp::SIP_AUTHENTICATION_SCHEME, empty))
        })?;
        let scheme = text(scheme)?;
        let resynchronisation = match part(avp::SIP_AUTHORIZATION) {
            None => None,
            Some(avp) => {
                let read = avp.as_octet_string().and_then(|data| {
                    let (rand, auts) = data.split_first_chunk::<16>()?;
                    Some((*rand, <[u8; 14]>::try_from(auts).ok()?))
                });
                let wrong = || BadRequest::new(INVALID_AVP_LENGTH, avp.clone());
                Some(read.ok_or_else(wrong)?)
            }
        };

        let server_name = text(wanted(msg, avp::SERVER_NAME, 0)?)?;
        Ok(Self {
            user_name,
            public_identity,
            server_name,
            number_of_items,
            scheme,
            resynchronisation,
        })
    }
}

/// What the HSS reads of a SAR (TS 29.229 §6.1.3). No `Debug`: it has the identities.
pub struct ServerAssignmentRequest {
    /// Absent where TS 29.228 Table 6.1.2.1 allows it only.
    pub user_name: Option<String>,
    /// More than one, or none beside a User-Name, for a deregistration only. See
    /// [`Self::one_identity`].
    pub public_identities: Vec<String>,
    pub server_name: String,
    pub assignment_type: ServerAssignmentType,
    /// The S-CSCF has the profile already.
    pub has_user_data: bool,
    second_identity: Option<Avp>,
}

impl ServerAssignmentRequest {
    pub fn read(msg: &DiameterMessage) -> Result<Self, BadRequest> {
        use ServerAssignmentType::{NoAssignment, UnregisteredUser};
        let invalid = |avp: &Avp| BadRequest::new(INVALID_AVP_VALUE, avp.clone());
        let server_name = text(wanted(msg, avp::SERVER_NAME, 0)?)?;
        let kind = wanted(msg, avp::SERVER_ASSIGNMENT_TYPE, 4)?;
        let assignment_type =
            ServerAssignmentType::of_cx(number(kind)?).ok_or_else(|| invalid(kind))?;
        let available = wanted(msg, avp::USER_DATA_ALREADY_AVAILABLE, 4)?;
        let has_user_data = match number(available)? {
            0 => false,
            1 => true,
            _ => return Err(invalid(available)),
        };
        let identities = || {
            let ours = |avp: &&Avp| {
                avp.code == avp::PUBLIC_IDENTITY && avp.vendor_id == Some(NEXTGCORE_3GPP_VENDOR_ID)
            };
            msg.avps.iter().filter(ours)
        };
        let public_identities = identities().map(text).collect::<Result<Vec<_>, _>>()?;
        let dereg = assignment_type.is_deregistration();
        let has_name = msg.find_avp(avp_code::USER_NAME).is_some();
        if public_identities.is_empty() && !(dereg && has_name) {
            wanted(msg, avp::PUBLIC_IDENTITY, 0)?;
        }
        let may_lack_name = dereg || matches!(assignment_type, NoAssignment | UnregisteredUser);
        let user_name = match has_name || !may_lack_name {
            true => Some(user_name(msg)?),
            false => None,
        };
        Ok(Self {
            user_name,
            public_identities,
            server_name,
            assignment_type,
            has_user_data,
            second_identity: identities().nth(1).filter(|_| !dereg).cloned(),
        })
    }

    /// The refusal of several identities where there has to be one (TS 29.228 §6.1.2.1,
    /// step 3). It is apart, because the identities are checked before it.
    pub fn one_identity(&self) -> Result<(), BadRequest> {
        let second = self.second_identity.as_ref();
        second.map_or(Ok(()), |second| {
            Err(BadRequest::new(AVP_OCCURS_TOO_MANY_TIMES, second.clone()))
        })
    }
}

/// What the HSS reads of an LIR (TS 29.229 §6.1.5). No `Debug`: it has the identity.
pub struct LocationInfoRequest {
    pub public_identity: String,
    /// The request is for a call from the user, and not to them.
    pub originating: bool,
}

impl LocationInfoRequest {
    pub fn read(msg: &DiameterMessage) -> Result<Self, BadRequest> {
        let originating = msg.find_vendor_avp(avp::ORIGINATING_REQUEST, NEXTGCORE_3GPP_VENDOR_ID);
        Ok(Self {
            public_identity: text(wanted(msg, avp::PUBLIC_IDENTITY, 0)?)?,
            originating: originating.is_some(),
        })
    }
}

/// The result of a Cx answer (TS 29.228 §7.6).
#[derive(Debug)]
pub enum CxResult {
    /// Result-Code: a code of the Diameter base protocol.
    Base(u32),
    /// Result-Code of a request with a missing or wrong AVP, with Failed-AVP.
    Bad(BadRequest),
    /// Experimental-Result of the vendor 3GPP: a code of [`exp_result`].
    Cx(u32),
}

/// A Cx answer with what each of them has (TS 29.229 §6.1).
pub fn create_answer(
    request: &DiameterMessage,
    origin_host: &str,
    origin_realm: &str,
    result: CxResult,
) -> DiameterMessage {
    let mut msg = DiameterMessage::new_answer(request);
    if let Some(id) = request.session_id() {
        let id = AvpData::Utf8String(id.to_string());
        msg.add_avp(Avp::mandatory(avp_code::SESSION_ID, id));
    }
    let vendor_id = || {
        let id = AvpData::Unsigned32(NEXTGCORE_3GPP_VENDOR_ID);
        Avp::mandatory(avp_code::VENDOR_ID, id)
    };
    msg.add_avp(Avp::mandatory(
        avp_code::VENDOR_SPECIFIC_APPLICATION_ID,
        AvpData::Grouped(vec![
            vendor_id(),
            Avp::mandatory(
                avp_code::AUTH_APPLICATION_ID,
                AvpData::Unsigned32(CX_APPLICATION_ID),
            ),
        ]),
    ));
    let mut failed = None;
    let base = match result {
        CxResult::Base(code) => Some(code),
        CxResult::Bad(bad) => {
            failed = Some(*bad.failed);
            Some(bad.result_code)
        }
        CxResult::Cx(code) => {
            msg.add_avp(Avp::mandatory(
                avp_code::EXPERIMENTAL_RESULT,
                AvpData::Grouped(vec![
                    vendor_id(),
                    Avp::mandatory(
                        avp_code::EXPERIMENTAL_RESULT_CODE,
                        AvpData::Unsigned32(code),
                    ),
                ]),
            ));
            None
        }
    };
    if let Some(code) = base {
        msg.add_avp(Avp::mandatory(
            avp_code::RESULT_CODE,
            AvpData::Unsigned32(code),
        ));
        // RFC 6733 §7.1.3: the protocol errors.
        if (3000..4000).contains(&code) {
            msg.header.set_error();
        }
    }
    // NO_STATE_MAINTAINED
    msg.add_avp(Avp::mandatory(
        avp_code::AUTH_SESSION_STATE,
        AvpData::Enumerated(1),
    ));
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_HOST,
        AvpData::DiameterIdentity(origin_host.to_string()),
    ));
    msg.add_avp(Avp::mandatory(
        avp_code::ORIGIN_REALM,
        AvpData::DiameterIdentity(origin_realm.to_string()),
    ));
    if let Some(failed) = failed {
        msg.add_avp(Avp::mandatory(
            avp_code::FAILED_AVP,
            AvpData::Grouped(vec![failed]),
        ));
    }
    msg
}

/// The Server-Name AVP: the SIP URI of the S-CSCF that has the user.
pub fn server_name_avp(uri: &str) -> Avp {
    vendor(avp::SERVER_NAME, AvpData::Utf8String(uri.to_string()))
}

/// The Server-Capabilities AVP for a user that no S-CSCF has: the SIP URI of the one to
/// select, and no capability beside it (TS 29.228 §6.7).
pub fn server_capabilities_avp(uri: &str) -> Avp {
    vendor(
        avp::SERVER_CAPABILITIES,
        AvpData::Grouped(vec![server_name_avp(uri)]),
    )
}

/// The User-Name AVP: a private identity.
pub fn user_name_avp(private: &str) -> Avp {
    Avp::mandatory(
        avp_code::USER_NAME,
        AvpData::Utf8String(private.to_string()),
    )
}

/// The User-Data AVP: the service profile, an XML document (TS 29.228 Annex E).
pub fn user_data_avp(xml: String) -> Avp {
    vendor(
        avp::USER_DATA,
        AvpData::OctetString(xml.into_bytes().into()),
    )
}

/// One authentication vector of IMS AKA (TS 33.203 §6.1). `Debug` shows nothing of it.
pub struct ImsAkaVector {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub xres: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}

impl std::fmt::Debug for ImsAkaVector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImsAkaVector")
    }
}

/// Adds to an MAA who it is for and the vectors, in the order of their use
/// (TS 29.228 Tables 6.3.4 and 6.3.5).
pub fn add_vectors(
    answer: &mut DiameterMessage,
    request: &MultimediaAuthRequest,
    vectors: &[ImsAkaVector],
) {
    answer.add_avp(Avp::mandatory(
        avp_code::USER_NAME,
        AvpData::Utf8String(request.user_name.clone()),
    ));
    answer.add_avp(vendor(
        avp::PUBLIC_IDENTITY,
        AvpData::Utf8String(request.public_identity.clone()),
    ));
    answer.add_avp(vendor(
        avp::SIP_NUMBER_AUTH_ITEMS,
        AvpData::Unsigned32(vectors.len() as u32),
    ));
    for (at, one) in vectors.iter().enumerate() {
        let octets = |data: &[u8]| AvpData::OctetString(bytes::Bytes::copy_from_slice(data));
        let mut item = Vec::with_capacity(6);
        if vectors.len() > 1 {
            let number = AvpData::Unsigned32(at as u32 + 1);
            item.push(vendor(avp::SIP_ITEM_NUMBER, number));
        }
        let scheme = AvpData::Utf8String(auth_scheme::IMS_AKA.to_string());
        item.push(vendor(avp::SIP_AUTHENTICATION_SCHEME, scheme));
        let challenge = [one.rand, one.autn].concat();
        item.push(vendor(avp::SIP_AUTHENTICATE, octets(&challenge)));
        item.push(vendor(avp::SIP_AUTHORIZATION, octets(&one.xres)));
        item.push(vendor(avp::CONFIDENTIALITY_KEY, octets(&one.ck)));
        item.push(vendor(avp::INTEGRITY_KEY, octets(&one.ik)));
        answer.add_avp(vendor(avp::SIP_AUTH_DATA_ITEM, AvpData::Grouped(item)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_uar() {
        let msg = create_uar(
            "session123",
            "icscf.ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "sip:user@ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
        );

        assert_eq!(msg.header.command_code, cmd::USER_AUTHORIZATION);
        assert_eq!(msg.header.application_id, CX_APPLICATION_ID);
        assert!(msg.header.is_request());
    }

    #[test]
    fn test_create_mar() {
        let msg = create_mar(
            "session123",
            "scscf.ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "sip:user@ims.mnc001.mcc001.3gppnetwork.org",
            "user@ims.mnc001.mcc001.3gppnetwork.org",
            1,
            auth_scheme::IMS_AKA,
        );

        assert_eq!(msg.header.command_code, cmd::MULTIMEDIA_AUTH);
        assert_eq!(msg.header.application_id, CX_APPLICATION_ID);
    }

    #[test]
    fn test_create_sar() {
        let msg = create_sar(
            "session123",
            "scscf.ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "sip:user@ims.mnc001.mcc001.3gppnetwork.org",
            "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org",
            ServerAssignmentType::Registration,
        );

        assert_eq!(msg.header.command_code, cmd::SERVER_ASSIGNMENT);
        assert_eq!(msg.header.application_id, CX_APPLICATION_ID);
    }
    /// One AVP, by hand: code, flags, length, the vendor with the V flag, the value and the
    /// padding (RFC 6733 §4.1).
    fn octets(code: u32, flags: u8, value: &[u8]) -> Vec<u8> {
        let vendor: &[u8] = if flags & 0x80 != 0 {
            &[0, 0, 0x28, 0xaf]
        } else {
            &[]
        };
        let length = (8 + vendor.len() + value.len()) as u32;
        let mut avp = code.to_be_bytes().to_vec();
        avp.push(flags);
        avp.extend(&length.to_be_bytes()[1..]);
        avp.extend(vendor);
        avp.extend(value);
        avp.resize(avp.len().next_multiple_of(4), 0);
        avp
    }

    /// A Cx message, by hand (RFC 6733 §3).
    fn message(flags: u8, command: u32, avps: &[Vec<u8>]) -> Vec<u8> {
        let avps = avps.concat();
        let mut msg = vec![1];
        msg.extend(&(20 + avps.len() as u32).to_be_bytes()[1..]);
        msg.push(flags);
        msg.extend(&command.to_be_bytes()[1..]);
        msg.extend([1, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9]);
        msg.extend(avps);
        msg
    }

    fn read(octets: Vec<u8>) -> DiameterMessage {
        DiameterMessage::decode(&mut octets.into()).expect("a message")
    }

    const M: u8 = 0x40;
    const VM: u8 = 0xc0;
    /// Vendor-Specific-Application-Id of Cx.
    const CX: &[u8] = &[
        0, 0, 1, 0x0a, 0x40, 0, 0, 12, 0, 0, 0x28, 0xaf, 0, 0, 1, 2, 0x40, 0, 0, 12, 1, 0, 0, 0,
    ];

    fn request(command: u32, own: &[Vec<u8>]) -> DiameterMessage {
        let mut avps = vec![
            octets(263, M, b"cscf;1;2"),
            octets(260, M, CX),
            octets(277, M, &[0, 0, 0, 1]),
            octets(264, M, b"cscf.ims.example.org"),
            octets(296, M, b"ims.example.org"),
            octets(283, M, b"ims.example.org"),
            octets(1, M, b"001010000000001@ims.example.org"),
            octets(601, VM, b"sip:+15550001@ims.example.org"),
        ];
        avps.extend_from_slice(own);
        // The Call-Id that a CSCF adds, without the M flag: to be ignored.
        avps.push(octets(494, 0, b"call-1"));
        read(message(0xc0, command, &avps))
    }

    fn answer(flags: u8, command: u32, result: Vec<u8>, own: &[Vec<u8>]) -> Vec<u8> {
        let mut avps = vec![
            octets(263, M, b"cscf;1;2"),
            octets(260, M, CX),
            result,
            octets(277, M, &[0, 0, 0, 1]),
            octets(264, M, b"hss.example.org"),
            octets(296, M, b"example.org"),
        ];
        avps.extend_from_slice(own);
        message(flags, command, &avps)
    }

    fn answered(request: &DiameterMessage, result: CxResult) -> DiameterMessage {
        create_answer(request, "hss.example.org", "example.org", result)
    }

    #[test]
    fn a_uar_is_read_and_answered_octet_for_octet() {
        let visited = octets(600, VM, b"ims.example.org");
        for (given, wanted) in [
            (None, UserAuthorizationType::Registration),
            (Some(0), UserAuthorizationType::Registration),
            (Some(1), UserAuthorizationType::DeRegistration),
            (Some(2), UserAuthorizationType::RegistrationAndCapabilities),
        ] {
            let mut own = vec![visited.clone()];
            own.extend(given.map(|kind| octets(623, VM, &[0, 0, 0, kind])));
            let uar = UserAuthorizationRequest::read(&request(300, &own)).expect("a UAR");
            assert_eq!(uar.user_name, "001010000000001@ims.example.org");
            assert_eq!(uar.public_identity, "sip:+15550001@ims.example.org");
            assert_eq!(uar.authorization_type, wanted);
        }

        let uar = request(300, &[visited]);
        let mut uaa = answered(&uar, CxResult::Cx(exp_result::FIRST_REGISTRATION));
        uaa.add_avp(server_capabilities_avp("sip:scscf.ims.example.org:6060"));
        let experimental = [
            octets(266, M, &[0, 0, 0x28, 0xaf]),
            octets(298, M, &2001u32.to_be_bytes()),
        ]
        .concat();
        let name = octets(602, VM, b"sip:scscf.ims.example.org:6060");
        let wanted = answer(
            0x40,
            300,
            octets(297, M, &experimental),
            &[octets(603, VM, &name)],
        );
        assert_eq!(uaa.encode().to_vec(), wanted);

        let mut uaa = answered(&uar, CxResult::Base(2001));
        uaa.add_avp(server_name_avp("sip:scscf.ims.example.org:6060"));
        let wanted = answer(0x40, 300, octets(268, M, &2001u32.to_be_bytes()), &[name]);
        assert_eq!(uaa.encode().to_vec(), wanted);
    }

    fn sar(kind: u32, available: u8) -> Vec<Vec<u8>> {
        vec![
            octets(602, VM, b"sip:scscf.ims.example.org:6060"),
            octets(614, VM, &kind.to_be_bytes()),
            octets(624, VM, &[0, 0, 0, available]),
        ]
    }

    #[test]
    fn a_sar_is_read_and_answered_octet_for_octet() {
        for (available, has_user_data) in [(0, false), (1, true)] {
            let msg = request(301, &sar(1, available));
            let Ok(read) = ServerAssignmentRequest::read(&msg) else {
                panic!("not read");
            };
            let user = "001010000000001@ims.example.org";
            assert_eq!(read.user_name.as_deref(), Some(user));
            assert_eq!(read.public_identities, ["sip:+15550001@ims.example.org"]);
            assert_eq!(read.server_name, "sip:scscf.ims.example.org:6060");
            assert_eq!(read.assignment_type, ServerAssignmentType::Registration);
            assert_eq!(read.has_user_data, has_user_data);
            assert!(read.one_identity().is_ok());
        }
        for value in 0..16 {
            let read = ServerAssignmentRequest::read(&request(301, &sar(value, 0)));
            match read {
                Ok(read) => assert_eq!(read.assignment_type as u32, value),
                Err(bad) => {
                    assert!(value > 11, "{value}");
                    assert_eq!((bad.result_code, bad.failed.code), (5004, 614));
                }
            }
        }

        let msg = request(301, &sar(1, 0));
        let mut saa = answered(&msg, CxResult::Base(2001));
        saa.add_avp(user_name_avp("001010000000001@ims.example.org"));
        saa.add_avp(user_data_avp("<IMSSubscription/>".to_string()));
        let own = [
            octets(1, M, b"001010000000001@ims.example.org"),
            octets(606, VM, b"<IMSSubscription/>"),
        ];
        let wanted = answer(0x40, 301, octets(268, M, &2001u32.to_be_bytes()), &own);
        assert_eq!(saa.encode().to_vec(), wanted);
    }

    /// TS 29.228 Table 6.1.2.1.
    #[test]
    fn the_identities_of_a_sar_depend_on_its_type() {
        let code = |bad: BadRequest| (bad.result_code, bad.failed.code);
        let user = octets(1, M, b"u@ims.example.org");
        let public = octets(601, VM, b"sip:a@ims.example.org");
        let second = octets(601, VM, b"sip:b@ims.example.org");
        for kind in 0..12 {
            let sar = |identities: &[&[u8]]| {
                let avps: Vec<_> = identities.iter().map(|one| one.to_vec()).collect();
                let msg = read(message(0xc0, 301, &[avps, sar(kind, 0)].concat()));
                ServerAssignmentRequest::read(&msg)
            };
            let dereg = [4, 5, 6, 7, 8, 11].contains(&kind);
            assert!(sar(&[&user, &public]).is_ok());
            let both = sar(&[&user, &public, &second]).expect("read");
            assert_eq!(both.public_identities.len(), 2);
            let wanted = if dereg { Ok(()) } else { Err((5009, 601)) };
            assert_eq!(both.one_identity().map_err(code), wanted, "{kind}");
            let wanted = if dereg { Ok(()) } else { Err((5005, 601)) };
            assert_eq!(sar(&[&user]).map(|_| ()).map_err(code), wanted, "{kind}");
            let may = dereg || [0, 3].contains(&kind);
            let wanted = if may { Ok(()) } else { Err((5005, 1)) };
            assert_eq!(sar(&[&public]).map(|_| ()).map_err(code), wanted, "{kind}");
            assert_eq!(sar(&[]).map(|_| ()).map_err(code), Err((5005, 601)));
        }
        let missing = |without: usize| {
            let mut avps = vec![user.clone(), public.clone()];
            let mut own = sar(1, 0);
            own.remove(without);
            avps.extend(own);
            let msg = read(message(0xc0, 301, &avps));
            ServerAssignmentRequest::read(&msg)
                .map(|_| ())
                .map_err(code)
        };
        assert_eq!(missing(0), Err((5005, 602)));
        assert_eq!(missing(1), Err((5005, 614)));
        assert_eq!(missing(2), Err((5005, 624)));
        let msg = request(301, &sar(1, 2));
        let read = ServerAssignmentRequest::read(&msg);
        assert_eq!(read.map(|_| ()).map_err(code), Err((5004, 624)));
    }

    #[test]
    fn an_lir_is_read_and_answered_octet_for_octet() {
        let msg = request(302, &[]);
        let lir = LocationInfoRequest::read(&msg).expect("an LIR");
        assert_eq!(lir.public_identity, "sip:+15550001@ims.example.org");
        assert!(!lir.originating);
        let from = request(302, &[octets(633, VM, &[0; 4])]);
        assert!(
            LocationInfoRequest::read(&from)
                .expect("an LIR")
                .originating
        );
        let nobody = read(message(0xc0, 302, &[]));
        let Err(bad) = LocationInfoRequest::read(&nobody) else {
            panic!("read without Public-Identity");
        };
        assert_eq!((bad.result_code, bad.failed.code), (5005, 601));

        let mut lia = answered(&msg, CxResult::Base(2001));
        lia.add_avp(server_name_avp("sip:scscf.ims.example.org:6060"));
        let own = [octets(602, VM, b"sip:scscf.ims.example.org:6060")];
        let wanted = answer(0x40, 302, octets(268, M, &2001u32.to_be_bytes()), &own);
        assert_eq!(lia.encode().to_vec(), wanted);
    }

    fn mar(number: u32, parts: &[Vec<u8>]) -> DiameterMessage {
        request(
            303,
            &[
                octets(607, VM, &number.to_be_bytes()),
                octets(612, VM, &parts.concat()),
                octets(602, VM, b"sip:scscf.ims.example.org:6060"),
            ],
        )
    }

    fn scheme() -> Vec<u8> {
        octets(608, VM, b"Digest-AKAv1-MD5")
    }

    #[test]
    fn a_mar_is_read() {
        let read = MultimediaAuthRequest::read(&mar(1, &[scheme()])).expect("a MAR");
        assert_eq!(read.user_name, "001010000000001@ims.example.org");
        assert_eq!(read.public_identity, "sip:+15550001@ims.example.org");
        assert_eq!(read.server_name, "sip:scscf.ims.example.org:6060");
        assert_eq!(read.number_of_items, 1);
        assert_eq!(read.scheme, auth_scheme::IMS_AKA);
        assert!(read.resynchronisation.is_none());

        let failed = [[0x11; 16].as_slice(), &[0x22; 14]].concat();
        let msg = mar(1, &[scheme(), octets(610, VM, &failed)]);
        let read = MultimediaAuthRequest::read(&msg).expect("a MAR");
        assert_eq!(read.resynchronisation, Some(([0x11; 16], [0x22; 14])));
    }

    #[test]
    fn an_maa_has_each_vector_octet_for_octet() {
        let vector = |n: u8| ImsAkaVector {
            rand: [n; 16],
            autn: [n + 1; 16],
            xres: [n + 2; 8],
            ck: [n + 3; 16],
            ik: [n + 4; 16],
        };
        let item = |number: Option<u8>, n: u8| {
            let mut parts = Vec::new();
            parts.extend(number.map(|number| octets(613, VM, &[0, 0, 0, number])));
            parts.push(scheme());
            parts.push(octets(609, VM, &[[n; 16], [n + 1; 16]].concat()));
            parts.push(octets(610, VM, &[n + 2; 8]));
            parts.push(octets(625, VM, &[n + 3; 16]));
            parts.push(octets(626, VM, &[n + 4; 16]));
            octets(612, VM, &parts.concat())
        };
        let msg = mar(2, &[scheme()]);
        let read = MultimediaAuthRequest::read(&msg).expect("a MAR");
        for (vectors, items) in [
            (vec![vector(0x10)], vec![item(None, 0x10)]),
            (
                vec![vector(0x10), vector(0x20)],
                vec![item(Some(1), 0x10), item(Some(2), 0x20)],
            ),
        ] {
            let mut maa = answered(&msg, CxResult::Base(2001));
            add_vectors(&mut maa, &read, &vectors);
            let mut own = vec![
                octets(1, M, b"001010000000001@ims.example.org"),
                octets(601, VM, b"sip:+15550001@ims.example.org"),
                octets(607, VM, &[0, 0, 0, items.len() as u8]),
            ];
            own.extend(items);
            let wanted = answer(0x40, 303, octets(268, M, &2001u32.to_be_bytes()), &own);
            assert_eq!(maa.encode().to_vec(), wanted);
            assert_eq!(format!("{:?}", vectors[0]), "ImsAkaVector");
        }
    }

    /// RFC 6733 §7.1.5: the code, and the AVP in Failed-AVP.
    #[test]
    fn a_missing_or_wrong_avp_is_named() {
        let code = |bad: BadRequest| (bad.result_code, bad.failed.code);
        let uar = |own: &[Vec<u8>]| UserAuthorizationRequest::read(&request(300, own)).map(|_| ());
        let mar_of = |msg| MultimediaAuthRequest::read(&msg).map(|_| ());

        assert_eq!(uar(&[]).map_err(code), Err((5005, 600)));
        let visited = octets(600, VM, b"v");
        let wrong = octets(623, VM, &[0, 0, 0, 3]);
        assert_eq!(
            uar(&[visited.clone(), wrong]).map_err(code),
            Err((5004, 623))
        );
        let long = octets(623, VM, &[0, 0, 0, 1, 0]);
        assert_eq!(uar(&[visited, long]).map_err(code), Err((5014, 623)));

        assert_eq!(mar_of(mar(0, &[scheme()])).map_err(code), Err((5004, 607)));
        assert_eq!(mar_of(mar(1, &[])).map_err(code), Err((5005, 608)));
        for length in [0, 16, 29, 31] {
            let short = octets(610, VM, &vec![1; length]);
            let read = mar_of(mar(1, &[scheme(), short]));
            assert_eq!(read.map_err(code), Err((5014, 610)), "{length}");
        }

        let nobody = read(message(0xc0, 300, &[octets(263, M, b"cscf;1;2")]));
        let Err(bad) = UserAuthorizationRequest::read(&nobody) else {
            panic!("read without User-Name");
        };
        assert_eq!(
            answered(&nobody, CxResult::Bad(bad)).encode().to_vec(),
            answer(
                0x40,
                300,
                octets(268, M, &5005u32.to_be_bytes()),
                &[octets(279, M, &octets(1, M, b""))],
            )
        );
    }

    /// RFC 6733 §7.2: the E flag for the protocol errors only.
    #[test]
    fn a_protocol_error_has_the_error_flag() {
        let msg = request(302, &[]);
        for (code, flags) in [(3001u32, 0x60), (5012, 0x40)] {
            assert_eq!(
                answered(&msg, CxResult::Base(code)).encode().to_vec(),
                answer(flags, 302, octets(268, M, &code.to_be_bytes()), &[])
            );
        }
    }
}
