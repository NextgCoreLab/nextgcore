//! GTPv2 Protocol Implementation
//!
//! This module implements GTPv2-C (Control Plane) as specified in 3GPP TS 29.274.

pub mod builder;
pub mod header;
pub mod ie;
pub mod message;
pub mod options;
pub mod peers;
pub mod recovery;
pub mod teid_pool;
pub mod types;
pub mod xact;

// Re-export header types
pub use header::{
    Gtp2Header, Gtp2MessageType, GTP2_TEID_LEN, GTP2_VERSION_0, GTP2_VERSION_1, GTPV2C_HEADER_LEN,
    GTPV2C_HEADER_LEN_NO_TEID,
};

// Re-export message types
pub use message::{
    CreateBearerRequest, CreateBearerResponse, CreateSessionRequest, CreateSessionResponse,
    DeleteBearerRequest, DeleteBearerResponse, DeleteSessionRequest, DeleteSessionResponse,
    DownlinkDataNotification, DownlinkDataNotificationAcknowledge, Gtp2Message,
    ModifyBearerRequest, ModifyBearerResponse, ReleaseAccessBearersRequest,
    ReleaseAccessBearersResponse,
};

pub use options::ProtocolOptions;

// Re-export IE types
pub use ie::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2ApnRestrictionIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2EbiIe,
    Gtp2FTeidIe, Gtp2Ie, Gtp2IeType, Gtp2IndicationIe, Gtp2MmContextIe, Gtp2PaaIe,
    Gtp2PdnConnectionIe, Gtp2PdnTypeIe, Gtp2RatTypeIe, Gtp2RecoveryIe, Gtp2SelectionModeIe,
    Gtp2ServingNetworkIe, Gtp2UliIe, MM_CONTEXT_KASME_LEN, MM_CONTEXT_NCC_AT_HANDOVER,
    MM_CONTEXT_NH_LEN, MM_CONTEXT_SECURITY_MODE_EPS,
};
// Note: Gtp2CauseIe is in ie module, types module has a different Gtp2CauseIe
pub use ie::Gtp2CauseIe;

// Re-export types
/// TS 29.274 Table 8.4-1 cause octets, derived from [`Gtp2Cause`] (#1024, #1037).
pub use types::cause;
pub use types::{
    Gtp2Ambr, Gtp2ApnRestriction, Gtp2Arp, Gtp2Cause, Gtp2DaylightSavingTime,
    Gtp2ExtensionHeaderType, Gtp2FTeid, Gtp2FTeidInterfaceType, Gtp2NodeType, Gtp2PduType,
    Gtp2RatType, Gtp2SelectionMode, Gtp2UeTimeZone, Gtp2UliFlags, GTP2_F_TEID_HDR_LEN,
    GTP2_F_TEID_IPV4V6_LEN, GTP2_F_TEID_IPV4_LEN, GTP2_F_TEID_IPV6_LEN,
    GTP2_MAX_EXTENSION_HEADER_LEN, GTP2_MAX_INDIRECT_TUNNEL, GTP2_NUM_OF_EXTENSION_HEADER,
};

// Re-export builder functions and types
pub use builder::{
    build_create_session_request, build_delete_session_request, build_modify_bearer_request,
    Ambr as BuilderAmbr, FTeid as BuilderFTeid,
};

// Re-export the TS 23.007 §18 Restart counter comparison
pub use recovery::{note_restart_counter, restart_counter_order, RestartOrder};

// Re-export TEID pool
pub use teid_pool::TeidPool;

// Re-export transaction layer
pub use xact::{
    is_command, is_command_sequence, is_triggered_message, triggered_message_type,
    triggered_message_types, Gtp2LocalXact, Gtp2XactConfig, Gtp2XactMgr, Gtp2XactPoll,
    GTP2_COMMAND_SEQUENCE_FLAG, GTP2_MAX_INITIAL_SEQUENCE, GTP2_MAX_SEQUENCE,
};
