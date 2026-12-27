//! What a notification or callback request is, for its `3gpp-Sbi-Callback` header (#3445).
//!
//! An SCP or a SEPP knows from this header that a request is no service request (TS 29.500
//! §5.2.3.2.3, §6.10.7). An NF sends one with [`SbiClient::notify_json`], or builds it with
//! [`Callback::request`]; both ask for the type. `tests/callback_senders.rs` finds a sender
//! that uses neither.
//!
//! [`SbiClient::notify_json`]: crate::client::SbiClient::notify_json

use crate::message::SbiRequest;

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

#[cfg(test)]
mod tests {
    use super::*;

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
