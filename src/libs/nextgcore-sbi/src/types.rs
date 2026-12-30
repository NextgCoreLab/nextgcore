//! SBI Types and Constants
//!
//! This module defines the core types, enums, and constants for the SBI library,
//! matching the C implementation in lib/sbi/types.h

use serde::{Deserialize, Serialize};
use std::fmt;

/// SBI Service Types - matches nextgcore_sbi_service_type_e
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum SbiServiceType {
    Null = 0,
    NnrfNfm,
    NnrfDisc,
    NnrfOauth2,
    NudmSdm,
    NudmUecm,
    NudmUeau,
    NudmEe,
    NudmPp,
    NudmNiddau,
    NudmMt,
    NamfComm,
    NamfEvts,
    NamfMt,
    NamfLoc,
    NamfOam,
    /// TS 29.518 Namf_MBSBroadcast (`{apiRoot}/namf-mbs-bc/v1`), TS 23.501
    /// Table 7.2.2-1. The MB-SMF discovers the AMF by this service NAME, so the
    /// service has to be nameable here to reach an NFProfile at all (#392).
    NamfMbsBc,
    /// TS 29.518 Namf_MBSCommunication (`{apiRoot}/namf-mbs-comm/v1`),
    /// TS 23.501 Table 7.2.2-1.
    NamfMbsComm,
    NsmfPdusession,
    NsmfEventExposure,
    NsmfNidd,
    NausfAuth,
    NausfSorprotection,
    NausfUpuprotection,
    NnefPfdmanagement,
    NnefSmcontext,
    NnefEventexposure,
    /// TS 29.591 Nnef_UEId.
    NnefUeid,
    NpcfAmPolicyControl,
    NpcfSmpolicycontrol,
    NpcfPolicyauthorization,
    NpcfBdtpolicycontrol,
    NpcfEventexposure,
    NpcfUePolicyControl,
    NsmsfSms,
    NnssfNsselection,
    NnssfNssaiavailability,
    NudrDr,
    NudrGroupIdMap,
    NlmfLoc,
    /// TS 29.572 Nlmf_Broadcast, TS 23.501 Table 7.2.25-1.
    NlmfBroadcast,
    /// TS 29.572 Nlmf_Location data exposure, TS 23.501 Table 7.2.25-1.
    NlmfDataexposure,
    N5gEirEic,
    NbsfManagement,
    NchfSpendinglimitcontrol,
    NchfConvergedcharging,
    NchfOfflineonlycharging,
    NnwdafEventssubscription,
    NnwdafAnalyticsinfo,
    NgmlcLoc,
    NucmfProvisioning,
    NucmfUecapabilitymanagement,
    NhssSdm,
    NhssUecm,
    NhssUeau,
    NhssEe,
    NhssImsSdm,
    NhssImsUecm,
    NhssImsUeau,
    NseppTelescopic,
    NsorafSor,
    NspafSecuredPacket,
    NudsfDr,
    NnssaafNssaa,
    NneesEasregistration,
    NneesEasdiscovery,
    NmbsmfMbssession,
    /// TS 29.532 Nmbsmf_TMGI (Allocate/Deallocate), TS 23.247.
    NmbsmfTmgi,
    NnsacfNsac,
    /// TS 29.536 Nnsacf_SliceEventExposure. Typed so a consumer (NEF/DCCF/AF/
    /// NWDAF) can select the exposure service by type rather than by literal.
    NnsacfSliceEe,
    NdccfDatamanagement,
    /// TS 29.574 Ndccf_ContextManagement (`{apiRoot}/ndccf-contextmanagement/v1`),
    /// TS 23.501 Table 7.2.x / TS 23.288 §8.3.
    NdccfContextmanagement,
    NpinPinmanagement,
    NeasdfDnscontext,
    NtsctsfTimeSynchronization,
}

impl SbiServiceType {
    /// Maximum number of service types
    pub const MAX_NUM: usize = 60;

    /// Convert service type to service name string
    pub fn to_name(&self) -> &'static str {
        match self {
            Self::Null => "",
            Self::NnrfNfm => "nnrf-nfm",
            Self::NnrfDisc => "nnrf-disc",
            Self::NnrfOauth2 => "nnrf-oauth2",
            Self::NudmSdm => "nudm-sdm",
            Self::NudmUecm => "nudm-uecm",
            Self::NudmUeau => "nudm-ueau",
            Self::NudmEe => "nudm-ee",
            Self::NudmPp => "nudm-pp",
            Self::NudmNiddau => "nudm-niddau",
            Self::NudmMt => "nudm-mt",
            Self::NamfComm => "namf-comm",
            Self::NamfEvts => "namf-evts",
            Self::NamfMt => "namf-mt",
            Self::NamfLoc => "namf-loc",
            Self::NamfOam => "namf-oam",
            Self::NamfMbsBc => "namf-mbs-bc",
            Self::NamfMbsComm => "namf-mbs-comm",
            Self::NsmfPdusession => "nsmf-pdusession",
            Self::NsmfEventExposure => "nsmf-event-exposure",
            Self::NsmfNidd => "nsmf-nidd",
            Self::NausfAuth => "nausf-auth",
            Self::NausfSorprotection => "nausf-sorprotection",
            Self::NausfUpuprotection => "nausf-upuprotection",
            Self::NnefPfdmanagement => "nnef-pfdmanagement",
            Self::NnefSmcontext => "nnef-smcontext",
            Self::NnefEventexposure => "nnef-eventexposure",
            Self::NnefUeid => "nnef-ueid",
            Self::NpcfAmPolicyControl => "npcf-am-policy-control",
            Self::NpcfSmpolicycontrol => "npcf-smpolicycontrol",
            Self::NpcfPolicyauthorization => "npcf-policyauthorization",
            Self::NpcfBdtpolicycontrol => "npcf-bdtpolicycontrol",
            Self::NpcfEventexposure => "npcf-eventexposure",
            Self::NpcfUePolicyControl => "npcf-ue-policy-control",
            Self::NsmsfSms => "nsmsf-sms",
            Self::NnssfNsselection => "nnssf-nsselection",
            Self::NnssfNssaiavailability => "nnssf-nssaiavailability",
            Self::NudrDr => "nudr-dr",
            Self::NudrGroupIdMap => "nudr-group-id-map",
            Self::NlmfLoc => "nlmf-loc",
            Self::NlmfBroadcast => "nlmf-broadcast",
            Self::NlmfDataexposure => "nlmf-dataexposure",
            Self::N5gEirEic => "n5g-eir-eic",
            Self::NbsfManagement => "nbsf-management",
            Self::NchfSpendinglimitcontrol => "nchf-spendinglimitcontrol",
            Self::NchfConvergedcharging => "nchf-convergedcharging",
            Self::NchfOfflineonlycharging => "nchf-offlineonlycharging",
            Self::NnwdafEventssubscription => "nnwdaf-eventssubscription",
            Self::NnwdafAnalyticsinfo => "nnwdaf-analyticsinfo",
            Self::NgmlcLoc => "ngmlc-loc",
            Self::NucmfProvisioning => "nucmf-provisioning",
            Self::NucmfUecapabilitymanagement => "nucmf-uecapabilitymanagement",
            Self::NhssSdm => "nhss-sdm",
            Self::NhssUecm => "nhss-uecm",
            Self::NhssUeau => "nhss-ueau",
            Self::NhssEe => "nhss-ee",
            Self::NhssImsSdm => "nhss-ims-sdm",
            Self::NhssImsUecm => "nhss-ims-uecm",
            Self::NhssImsUeau => "nhss-ims-ueau",
            Self::NseppTelescopic => "nsepp-telescopic",
            Self::NsorafSor => "nsoraf-sor",
            Self::NspafSecuredPacket => "nspaf-secured-packet",
            Self::NudsfDr => "nudsf-dr",
            Self::NnssaafNssaa => "nnssaaf-nssaa",
            Self::NneesEasregistration => "nees-easregistration",
            Self::NneesEasdiscovery => "nees-easdiscovery",
            Self::NmbsmfMbssession => "nmbsmf-mbssession",
            Self::NmbsmfTmgi => "nmbsmf-tmgi",
            Self::NnsacfNsac => "nnsacf-nsac",
            Self::NnsacfSliceEe => "nnsacf-slice-ee",
            Self::NdccfDatamanagement => "ndccf-datamanagement",
            Self::NdccfContextmanagement => "ndccf-contextmanagement",
            Self::NpinPinmanagement => "npin-pinmanagement",
            Self::NeasdfDnscontext => "neasdf-dnscontext",
            Self::NtsctsfTimeSynchronization => "ntsctsf-time-synchronization",
        }
    }

    /// Convert service name string to service type
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "nnrf-nfm" => Some(Self::NnrfNfm),
            "nnrf-disc" => Some(Self::NnrfDisc),
            "nnrf-oauth2" => Some(Self::NnrfOauth2),
            "nudm-sdm" => Some(Self::NudmSdm),
            "nudm-uecm" => Some(Self::NudmUecm),
            "nudm-ueau" => Some(Self::NudmUeau),
            "nudm-ee" => Some(Self::NudmEe),
            "nudm-pp" => Some(Self::NudmPp),
            "nudm-niddau" => Some(Self::NudmNiddau),
            "nudm-mt" => Some(Self::NudmMt),
            "namf-comm" => Some(Self::NamfComm),
            "namf-evts" => Some(Self::NamfEvts),
            "namf-mt" => Some(Self::NamfMt),
            "namf-loc" => Some(Self::NamfLoc),
            "namf-oam" => Some(Self::NamfOam),
            "namf-mbs-bc" => Some(Self::NamfMbsBc),
            "namf-mbs-comm" => Some(Self::NamfMbsComm),
            "nsmf-pdusession" => Some(Self::NsmfPdusession),
            "nsmf-event-exposure" => Some(Self::NsmfEventExposure),
            "nsmf-nidd" => Some(Self::NsmfNidd),
            "nausf-auth" => Some(Self::NausfAuth),
            "nausf-sorprotection" => Some(Self::NausfSorprotection),
            "nausf-upuprotection" => Some(Self::NausfUpuprotection),
            "nnef-pfdmanagement" => Some(Self::NnefPfdmanagement),
            "nnef-smcontext" => Some(Self::NnefSmcontext),
            "nnef-eventexposure" => Some(Self::NnefEventexposure),
            "nnef-ueid" => Some(Self::NnefUeid),
            "npcf-am-policy-control" => Some(Self::NpcfAmPolicyControl),
            "npcf-smpolicycontrol" => Some(Self::NpcfSmpolicycontrol),
            "npcf-policyauthorization" => Some(Self::NpcfPolicyauthorization),
            "npcf-bdtpolicycontrol" => Some(Self::NpcfBdtpolicycontrol),
            "npcf-eventexposure" => Some(Self::NpcfEventexposure),
            "npcf-ue-policy-control" => Some(Self::NpcfUePolicyControl),
            "nsmsf-sms" => Some(Self::NsmsfSms),
            "nnssf-nsselection" => Some(Self::NnssfNsselection),
            "nnssf-nssaiavailability" => Some(Self::NnssfNssaiavailability),
            "nudr-dr" => Some(Self::NudrDr),
            "nudr-group-id-map" => Some(Self::NudrGroupIdMap),
            "nlmf-loc" => Some(Self::NlmfLoc),
            "nlmf-broadcast" => Some(Self::NlmfBroadcast),
            "nlmf-dataexposure" => Some(Self::NlmfDataexposure),
            "n5g-eir-eic" => Some(Self::N5gEirEic),
            "nbsf-management" => Some(Self::NbsfManagement),
            "nchf-spendinglimitcontrol" => Some(Self::NchfSpendinglimitcontrol),
            "nchf-convergedcharging" => Some(Self::NchfConvergedcharging),
            "nchf-offlineonlycharging" => Some(Self::NchfOfflineonlycharging),
            "nnwdaf-eventssubscription" => Some(Self::NnwdafEventssubscription),
            "nnwdaf-analyticsinfo" => Some(Self::NnwdafAnalyticsinfo),
            "ngmlc-loc" => Some(Self::NgmlcLoc),
            "nucmf-provisioning" => Some(Self::NucmfProvisioning),
            "nucmf-uecapabilitymanagement" => Some(Self::NucmfUecapabilitymanagement),
            "nhss-sdm" => Some(Self::NhssSdm),
            "nhss-uecm" => Some(Self::NhssUecm),
            "nhss-ueau" => Some(Self::NhssUeau),
            "nhss-ee" => Some(Self::NhssEe),
            "nhss-ims-sdm" => Some(Self::NhssImsSdm),
            "nhss-ims-uecm" => Some(Self::NhssImsUecm),
            "nhss-ims-ueau" => Some(Self::NhssImsUeau),
            "nsepp-telescopic" => Some(Self::NseppTelescopic),
            "nsoraf-sor" => Some(Self::NsorafSor),
            "nspaf-secured-packet" => Some(Self::NspafSecuredPacket),
            "nudsf-dr" => Some(Self::NudsfDr),
            "nnssaaf-nssaa" => Some(Self::NnssaafNssaa),
            "nees-easregistration" => Some(Self::NneesEasregistration),
            "nees-easdiscovery" => Some(Self::NneesEasdiscovery),
            "nmbsmf-mbssession" => Some(Self::NmbsmfMbssession),
            "nmbsmf-tmgi" => Some(Self::NmbsmfTmgi),
            "nnsacf-nsac" => Some(Self::NnsacfNsac),
            "nnsacf-slice-ee" => Some(Self::NnsacfSliceEe),
            "ndccf-datamanagement" => Some(Self::NdccfDatamanagement),
            "ndccf-contextmanagement" => Some(Self::NdccfContextmanagement),
            "npin-pinmanagement" => Some(Self::NpinPinmanagement),
            "neasdf-dnscontext" => Some(Self::NeasdfDnscontext),
            "ntsctsf-time-synchronization" => Some(Self::NtsctsfTimeSynchronization),
            _ => None,
        }
    }
}

impl fmt::Display for SbiServiceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_name())
    }
}

/// NF Type enumeration - matches OpenAPI_nf_type_e
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NfType {
    Nrf,
    Udm,
    Amf,
    Smf,
    Ausf,
    Nef,
    Pcf,
    Smsf,
    Nssf,
    Udr,
    Lmf,
    Gmlc,
    FiveGEir,
    Sepp,
    Upf,
    N3iwf,
    Af,
    Udsf,
    Bsf,
    Chf,
    Nwdaf,
    Pcscf,
    Cbcf,
    Hss,
    Ucmf,
    Scp,
    Nssaaf,
    Mfaf,
    Mbsmf,
    Mbstf,
    Panf,
    Tsctsf,
    Easdf,
    Ees,
    Dccf,
    Nsacf,
    Pkmf,
    Mnpf,
    Smsf5G,
    /// The Sensing Function, TS 23.137 (Rel-19 ISAC); TS 29.510 §6.1.6.3.3
    /// `SENF` (nextgsim#469).
    Senf,
    /// The Non-Seamless WLAN Offload Function (TS 33.501 Annex S, #2657).
    Nswof,
}

impl NfType {
    /// Whether `service` is one of this type of NF, whose services are named after it:
    /// `nudm-sdm` of the UDM, `nmbsmf-mbssession` of the MB_SMF.
    pub(crate) fn has_service(self, service: SbiServiceType) -> bool {
        let nf = self.to_str().to_ascii_lowercase();
        let of = |nf: String| {
            let rest = service.to_name().strip_prefix('n');
            let rest = rest.and_then(|s| s.strip_prefix(nf.as_str()));
            rest.is_some_and(|s| s.starts_with('-'))
        };
        of(nf.replace('_', "-")) || of(nf.replace('_', ""))
    }

    /// Inverse of [`Self::to_str`] (`"SMF"` -> `Smf`); `None` for an unknown name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "NRF" => Some(Self::Nrf),
            "UDM" => Some(Self::Udm),
            "AMF" => Some(Self::Amf),
            "SMF" => Some(Self::Smf),
            "AUSF" => Some(Self::Ausf),
            "NEF" => Some(Self::Nef),
            "PCF" => Some(Self::Pcf),
            "SMSF" => Some(Self::Smsf),
            "NSSF" => Some(Self::Nssf),
            "UDR" => Some(Self::Udr),
            "LMF" => Some(Self::Lmf),
            "GMLC" => Some(Self::Gmlc),
            "5G_EIR" => Some(Self::FiveGEir),
            "SEPP" => Some(Self::Sepp),
            "UPF" => Some(Self::Upf),
            "N3IWF" => Some(Self::N3iwf),
            "AF" => Some(Self::Af),
            "UDSF" => Some(Self::Udsf),
            "BSF" => Some(Self::Bsf),
            "CHF" => Some(Self::Chf),
            "NWDAF" => Some(Self::Nwdaf),
            "PCSCF" => Some(Self::Pcscf),
            "CBCF" => Some(Self::Cbcf),
            "HSS" => Some(Self::Hss),
            "UCMF" => Some(Self::Ucmf),
            "SCP" => Some(Self::Scp),
            "NSSAAF" => Some(Self::Nssaaf),
            "MFAF" => Some(Self::Mfaf),
            // TS 29.510 §6.1.6.3.3 spells it MB_SMF (#1680); "MBSMF", which this
            // tree used to emit, is still accepted on input.
            "MB_SMF" | "MBSMF" => Some(Self::Mbsmf),
            "MBSTF" => Some(Self::Mbstf),
            "PANF" => Some(Self::Panf),
            "TSCTSF" => Some(Self::Tsctsf),
            "EASDF" => Some(Self::Easdf),
            "EES" => Some(Self::Ees),
            "DCCF" => Some(Self::Dccf),
            "NSACF" => Some(Self::Nsacf),
            "PKMF" => Some(Self::Pkmf),
            "MNPF" => Some(Self::Mnpf),
            "SMSF_5G" => Some(Self::Smsf5G),
            "SENF" => Some(Self::Senf),
            "NSWOF" => Some(Self::Nswof),
            _ => None,
        }
    }

    pub fn to_str(&self) -> &'static str {
        match self {
            Self::Nrf => "NRF",
            Self::Udm => "UDM",
            Self::Amf => "AMF",
            Self::Smf => "SMF",
            Self::Ausf => "AUSF",
            Self::Nef => "NEF",
            Self::Pcf => "PCF",
            Self::Smsf => "SMSF",
            Self::Nssf => "NSSF",
            Self::Udr => "UDR",
            Self::Lmf => "LMF",
            Self::Gmlc => "GMLC",
            Self::FiveGEir => "5G_EIR",
            Self::Sepp => "SEPP",
            Self::Upf => "UPF",
            Self::N3iwf => "N3IWF",
            Self::Af => "AF",
            Self::Udsf => "UDSF",
            Self::Bsf => "BSF",
            Self::Chf => "CHF",
            Self::Nwdaf => "NWDAF",
            Self::Pcscf => "PCSCF",
            Self::Cbcf => "CBCF",
            Self::Hss => "HSS",
            Self::Ucmf => "UCMF",
            Self::Scp => "SCP",
            Self::Nssaaf => "NSSAAF",
            Self::Mfaf => "MFAF",
            Self::Mbsmf => "MB_SMF",
            Self::Mbstf => "MBSTF",
            Self::Panf => "PANF",
            Self::Tsctsf => "TSCTSF",
            Self::Easdf => "EASDF",
            Self::Ees => "EES",
            Self::Dccf => "DCCF",
            Self::Nsacf => "NSACF",
            Self::Pkmf => "PKMF",
            Self::Mnpf => "MNPF",
            Self::Smsf5G => "SMSF_5G",
            Self::Senf => "SENF",
            Self::Nswof => "NSWOF",
        }
    }

    /// Server-token spelling of the NF type for the HTTP `Server` (TS 29.500
    /// §6.10.8.2) and `User-Agent` (TS 29.500 Table 5.2.2.2-1) headers.
    ///
    /// Per TS 29.510 clause 6.1.6.3.3 the token is the uppercase NF-type
    /// enumeration value (e.g. `SMF`, `SCP`, `SEPP`, `5G_EIR`). It is combined
    /// with the NF Instance ID / FQDN by the caller as `<token>-<identity>`,
    /// e.g. `SMF-54804518-...` or `SCP-scp1.operator.com`.
    pub fn as_server_token(&self) -> &'static str {
        self.to_str()
    }

    /// Parse a TS 29.510 NFType enumeration value.
    ///
    /// The exact inverse of [`NfType::to_str`], covering every variant, so the
    /// two cannot drift. Comparison is case-insensitive because the NFType
    /// string arrives over the wire from a peer.
    ///
    /// Returns `None` for an unrecognised value. Callers must **not** substitute
    /// a default: when the value feeds OAuth2 token scoping, defaulting means
    /// minting a token for the wrong audience (see `nextgcore-nrfd`'s notify
    /// path, which previously fell back to `AMF`).
    pub fn from_nf_type_str(s: &str) -> Option<Self> {
        let upper = s.to_ascii_uppercase();
        Some(match upper.as_str() {
            "NRF" => Self::Nrf,
            "UDM" => Self::Udm,
            "AMF" => Self::Amf,
            "SMF" => Self::Smf,
            "AUSF" => Self::Ausf,
            "NEF" => Self::Nef,
            "PCF" => Self::Pcf,
            "SMSF" => Self::Smsf,
            "NSSF" => Self::Nssf,
            "UDR" => Self::Udr,
            "LMF" => Self::Lmf,
            "GMLC" => Self::Gmlc,
            "5G_EIR" => Self::FiveGEir,
            "SEPP" => Self::Sepp,
            "UPF" => Self::Upf,
            "N3IWF" => Self::N3iwf,
            "AF" => Self::Af,
            "UDSF" => Self::Udsf,
            "BSF" => Self::Bsf,
            "CHF" => Self::Chf,
            "NWDAF" => Self::Nwdaf,
            "PCSCF" => Self::Pcscf,
            "CBCF" => Self::Cbcf,
            "HSS" => Self::Hss,
            "UCMF" => Self::Ucmf,
            "SCP" => Self::Scp,
            "NSSAAF" => Self::Nssaaf,
            "MFAF" => Self::Mfaf,
            "MB_SMF" | "MBSMF" => Self::Mbsmf,
            "MBSTF" => Self::Mbstf,
            "PANF" => Self::Panf,
            "TSCTSF" => Self::Tsctsf,
            "EASDF" => Self::Easdf,
            "EES" => Self::Ees,
            "DCCF" => Self::Dccf,
            "NSACF" => Self::Nsacf,
            "PKMF" => Self::Pkmf,
            "MNPF" => Self::Mnpf,
            "SMSF_5G" => Self::Smsf5G,
            "SENF" => Self::Senf,
            "NSWOF" => Self::Nswof,
            _ => return None,
        })
    }
}

/// URI Scheme - matches OpenAPI_uri_scheme_e
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum UriScheme {
    #[default]
    Http,
    Https,
}

impl UriScheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl fmt::Display for UriScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// SBI Application Error Numbers - matches nextgcore_sbi_app_errno_e
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SbiAppError {
    N1SmError,
    N2SmError,
    SnssaiDenied,
    DnnDenied,
    PdutypeDenied,
    SscDenied,
    SubscriptionDenied,
    DnnNotSupported,
    PdutypeNotSupported,
    SscNotSupported,
    HomeRoutedRoamingRequired,
    OutOfLadnServiceArea,
    PrioritizedServicesOnly,
    PduSessionAnchorChange,
    TargetMmeCapability,
    NoEps5gsContinuity,
    UnableToPageUe,
    UeNotResponding,
    RejectedByUe,
    RejectedDueVplmnPolicy,
    HoTauInProgress,
    IntegrityProtectedMdrNotAcceptable,
    EbiExhausted,
    EbiRejectedLocalPolicy,
    EbiRejectedNoN26,
    DefaultEpsBearerInactive,
    HandoverResourceAllocationFailure,
    LateOverlappingRequest,
    DefaultEbiNotTransferred,
    NotSupportedWithIsmf,
    ServiceNotAuthorizedByNextHop,
    NoDataForwarding,
    SNssaiUnavailableDueToNsac,
    ExceededUeSliceDataRate,
    ExceededSliceDataRate,
    ContextNotFound,
    HigherPriorityRequestOngoing,
    UeInCmIdleState,
    InsufficientResourcesSlice,
    InsufficientResourcesSliceDnn,
    DnnCongestion,
    SNssaiCongestion,
    PeerNotResponding,
    NetworkFailure,
    UpfNotResponding,
    UeNotReachable,
}

impl SbiAppError {
    pub fn to_str(&self) -> &'static str {
        match self {
            Self::N1SmError => "N1_SM_ERROR",
            Self::N2SmError => "N2_SM_ERROR",
            Self::SnssaiDenied => "SNSSAI_DENIED",
            Self::DnnDenied => "DNN_DENIED",
            Self::PdutypeDenied => "PDUTYPE_DENIED",
            Self::SscDenied => "SSC_DENIED",
            Self::SubscriptionDenied => "SUBSCRIPTION_DENIED",
            Self::DnnNotSupported => "DNN_NOT_SUPPORTED",
            Self::PdutypeNotSupported => "PDUTYPE_NOT_SUPPORTED",
            Self::SscNotSupported => "SSC_NOT_SUPPORTED",
            Self::HomeRoutedRoamingRequired => "HOME_ROUTED_ROAMING_REQUIRED",
            Self::OutOfLadnServiceArea => "OUT_OF_LADN_SERVICE_AREA",
            Self::PrioritizedServicesOnly => "PRIORITIZED_SERVICES_ONLY",
            Self::PduSessionAnchorChange => "PDU_SESSION_ANCHOR_CHANGE",
            Self::TargetMmeCapability => "TARGET_MME_CAPABILITY",
            Self::NoEps5gsContinuity => "NO_EPS_5GS_CONTINUITY",
            Self::UnableToPageUe => "UNABLE_TO_PAGE_UE",
            Self::UeNotResponding => "UE_NOT_RESPONDING",
            Self::RejectedByUe => "REJECTED_BY_UE",
            Self::RejectedDueVplmnPolicy => "REJECTED_DUE_VPLMN_POLICY",
            Self::HoTauInProgress => "HO_TAU_IN_PROGRESS",
            Self::IntegrityProtectedMdrNotAcceptable => "INTEGRITY_PROTECTED_MDR_NOT_ACCEPTABLE",
            Self::EbiExhausted => "EBI_EXHAUSTED",
            Self::EbiRejectedLocalPolicy => "EBI_REJECTED_LOCAL_POLICY",
            Self::EbiRejectedNoN26 => "EBI_REJECTED_NO_N26",
            Self::DefaultEpsBearerInactive => "DEFAULT_EPS_BEARER_INACTIVE",
            Self::HandoverResourceAllocationFailure => "HANDOVER_RESOURCE_ALLOCATION_FAILURE",
            Self::LateOverlappingRequest => "LATE_OVERLAPPING_REQUEST",
            Self::DefaultEbiNotTransferred => "DEFAULT_EBI_NOT_TRANSFERRED",
            Self::NotSupportedWithIsmf => "NOT_SUPPORTED_WITH_ISMF",
            Self::ServiceNotAuthorizedByNextHop => "SERVICE_NOT_AUTHORIZED_BY_NEXT_HOP",
            Self::NoDataForwarding => "NO_DATA_FORWARDING",
            Self::SNssaiUnavailableDueToNsac => "S_NSSAI_UNAVAILABLE_DUE_TO_NSAC",
            Self::ExceededUeSliceDataRate => "EXCEEDED_UE_SLICE_DATA_RATE",
            Self::ExceededSliceDataRate => "EXCEEDED_SLICE_DATA_RATE",
            Self::ContextNotFound => "CONTEXT_NOT_FOUND",
            Self::HigherPriorityRequestOngoing => "HIGHER_PRIORITY_REQUEST_ONGOING",
            Self::UeInCmIdleState => "UE_IN_CM_IDLE_STATE",
            Self::InsufficientResourcesSlice => "INSUFFICIENT_RESOURCES_SLICE",
            Self::InsufficientResourcesSliceDnn => "INSUFFICIENT_RESOURCES_SLICE_DNN",
            Self::DnnCongestion => "DNN_CONGESTION",
            Self::SNssaiCongestion => "S_NSSAI_CONGESTION",
            Self::PeerNotResponding => "PEER_NOT_RESPONDING",
            Self::NetworkFailure => "NETWORK_FAILURE",
            Self::UpfNotResponding => "UPF_NOT_RESPONDING",
            Self::UeNotReachable => "UE_NOT_REACHABLE",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "N1_SM_ERROR" => Some(Self::N1SmError),
            "N2_SM_ERROR" => Some(Self::N2SmError),
            "SNSSAI_DENIED" => Some(Self::SnssaiDenied),
            "DNN_DENIED" => Some(Self::DnnDenied),
            "PDUTYPE_DENIED" => Some(Self::PdutypeDenied),
            "SSC_DENIED" => Some(Self::SscDenied),
            "SUBSCRIPTION_DENIED" => Some(Self::SubscriptionDenied),
            "DNN_NOT_SUPPORTED" => Some(Self::DnnNotSupported),
            "PDUTYPE_NOT_SUPPORTED" => Some(Self::PdutypeNotSupported),
            "SSC_NOT_SUPPORTED" => Some(Self::SscNotSupported),
            "HOME_ROUTED_ROAMING_REQUIRED" => Some(Self::HomeRoutedRoamingRequired),
            "OUT_OF_LADN_SERVICE_AREA" => Some(Self::OutOfLadnServiceArea),
            "PRIORITIZED_SERVICES_ONLY" => Some(Self::PrioritizedServicesOnly),
            "PDU_SESSION_ANCHOR_CHANGE" => Some(Self::PduSessionAnchorChange),
            "TARGET_MME_CAPABILITY" => Some(Self::TargetMmeCapability),
            "NO_EPS_5GS_CONTINUITY" => Some(Self::NoEps5gsContinuity),
            "UNABLE_TO_PAGE_UE" => Some(Self::UnableToPageUe),
            "UE_NOT_RESPONDING" => Some(Self::UeNotResponding),
            "REJECTED_BY_UE" => Some(Self::RejectedByUe),
            "REJECTED_DUE_VPLMN_POLICY" => Some(Self::RejectedDueVplmnPolicy),
            "HO_TAU_IN_PROGRESS" => Some(Self::HoTauInProgress),
            "INTEGRITY_PROTECTED_MDR_NOT_ACCEPTABLE" => {
                Some(Self::IntegrityProtectedMdrNotAcceptable)
            }
            "EBI_EXHAUSTED" => Some(Self::EbiExhausted),
            "EBI_REJECTED_LOCAL_POLICY" => Some(Self::EbiRejectedLocalPolicy),
            "EBI_REJECTED_NO_N26" => Some(Self::EbiRejectedNoN26),
            "DEFAULT_EPS_BEARER_INACTIVE" => Some(Self::DefaultEpsBearerInactive),
            "HANDOVER_RESOURCE_ALLOCATION_FAILURE" => Some(Self::HandoverResourceAllocationFailure),
            "LATE_OVERLAPPING_REQUEST" => Some(Self::LateOverlappingRequest),
            "DEFAULT_EBI_NOT_TRANSFERRED" => Some(Self::DefaultEbiNotTransferred),
            "NOT_SUPPORTED_WITH_ISMF" => Some(Self::NotSupportedWithIsmf),
            "SERVICE_NOT_AUTHORIZED_BY_NEXT_HOP" => Some(Self::ServiceNotAuthorizedByNextHop),
            "NO_DATA_FORWARDING" => Some(Self::NoDataForwarding),
            "S_NSSAI_UNAVAILABLE_DUE_TO_NSAC" => Some(Self::SNssaiUnavailableDueToNsac),
            "EXCEEDED_UE_SLICE_DATA_RATE" => Some(Self::ExceededUeSliceDataRate),
            "EXCEEDED_SLICE_DATA_RATE" => Some(Self::ExceededSliceDataRate),
            "CONTEXT_NOT_FOUND" => Some(Self::ContextNotFound),
            "HIGHER_PRIORITY_REQUEST_ONGOING" => Some(Self::HigherPriorityRequestOngoing),
            "UE_IN_CM_IDLE_STATE" => Some(Self::UeInCmIdleState),
            "INSUFFICIENT_RESOURCES_SLICE" => Some(Self::InsufficientResourcesSlice),
            "INSUFFICIENT_RESOURCES_SLICE_DNN" => Some(Self::InsufficientResourcesSliceDnn),
            "DNN_CONGESTION" => Some(Self::DnnCongestion),
            "S_NSSAI_CONGESTION" => Some(Self::SNssaiCongestion),
            "PEER_NOT_RESPONDING" => Some(Self::PeerNotResponding),
            "NETWORK_FAILURE" => Some(Self::NetworkFailure),
            "UPF_NOT_RESPONDING" => Some(Self::UpfNotResponding),
            "UE_NOT_REACHABLE" => Some(Self::UeNotReachable),
            _ => None,
        }
    }
}

impl fmt::Display for SbiAppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_of_the_nf_that_it_is_named_after() {
        for (nf, name) in [
            (NfType::Udm, "nudm-sdm"),
            (NfType::Pcf, "npcf-am-policy-control"),
            (NfType::Mbsmf, "nmbsmf-mbssession"),
            (NfType::FiveGEir, "n5g-eir-eic"),
        ] {
            let service = SbiServiceType::from_name(name).expect(name);
            assert!(nf.has_service(service), "{name}");
            for other in [NfType::Nrf, NfType::Smf, NfType::Smsf, NfType::Udr] {
                assert!(!other.has_service(service), "{name} of {other:?}");
            }
        }
    }

    /// Every `NfType` variant round-trips through `to_str` -> `from_nf_type_str`.
    ///
    /// This is the guard that keeps the two mappings from drifting. A partial
    /// reverse map is not a cosmetic problem: `nextgcore-nrfd` used a local
    /// 11-entry table for OAuth2 audience scoping and coerced every unmatched
    /// type to `AMF`, so 30 NF types received tokens for the wrong audience.
    #[test]
    fn test_nf_type_str_round_trip_is_total() {
        const ALL: &[NfType] = &[
            NfType::Nrf,
            NfType::Udm,
            NfType::Amf,
            NfType::Smf,
            NfType::Ausf,
            NfType::Nef,
            NfType::Pcf,
            NfType::Smsf,
            NfType::Nssf,
            NfType::Udr,
            NfType::Lmf,
            NfType::Gmlc,
            NfType::FiveGEir,
            NfType::Sepp,
            NfType::Upf,
            NfType::N3iwf,
            NfType::Af,
            NfType::Udsf,
            NfType::Bsf,
            NfType::Chf,
            NfType::Nwdaf,
            NfType::Pcscf,
            NfType::Cbcf,
            NfType::Hss,
            NfType::Ucmf,
            NfType::Scp,
            NfType::Nssaaf,
            NfType::Mfaf,
            NfType::Mbsmf,
            NfType::Mbstf,
            NfType::Panf,
            NfType::Tsctsf,
            NfType::Easdf,
            NfType::Ees,
            NfType::Dccf,
            NfType::Nsacf,
            NfType::Pkmf,
            NfType::Mnpf,
            NfType::Smsf5G,
            NfType::Senf,
            NfType::Nswof,
        ];

        for nf in ALL {
            let s = nf.to_str();
            assert_eq!(
                NfType::from_nf_type_str(s),
                Some(*nf),
                "{s} must parse back to the same variant"
            );
            // The NFType string arrives from a peer, so parsing is
            // case-insensitive.
            assert_eq!(
                NfType::from_nf_type_str(&s.to_ascii_lowercase()),
                Some(*nf),
                "{s} must parse case-insensitively"
            );
        }

        // Unrecognised values must stay None rather than resolving to anything.
        assert_eq!(NfType::from_nf_type_str("NOT_AN_NF"), None);
        assert_eq!(NfType::from_nf_type_str(""), None);
    }

    /// nextgsim#469 C1: the SenF is `SENF` (TS 29.510 §6.1.6.3.3, TS 23.137) in
    /// all three parsers, in `to_str` and on the wire (serde).
    #[test]
    fn the_senf_is_spelled_senf_469() {
        assert_eq!(NfType::Senf.to_str(), "SENF");
        assert_eq!(NfType::from_name("SENF"), Some(NfType::Senf));
        for spelling in ["SENF", "senf", "SenF"] {
            assert_eq!(
                NfType::from_nf_type_str(spelling),
                Some(NfType::Senf),
                "{spelling}"
            );
        }
        assert_eq!(serde_json::to_string(&NfType::Senf).unwrap(), "\"SENF\"");
        assert_eq!(
            serde_json::from_str::<NfType>("\"SENF\"").unwrap(),
            NfType::Senf
        );
        // Not to be confused with the old research sensing name.
        assert_eq!(NfType::from_nf_type_str("SEN"), None);
    }

    /// nextgsim#469 C1: adding `Senf` changes no existing NF type's spelling,
    /// in `to_str` (registration, discovery, token scopes, the `Server` header)
    /// or in serde (profiles). Pinned from main before the variant was added;
    /// the three serde spellings that differ from `to_str` are as they were.
    #[test]
    fn the_existing_nf_types_are_spelled_as_before_469() {
        const PINNED: &[(NfType, &str, &str)] = &[
            (NfType::Nrf, "NRF", "NRF"),
            (NfType::Udm, "UDM", "UDM"),
            (NfType::Amf, "AMF", "AMF"),
            (NfType::Smf, "SMF", "SMF"),
            (NfType::Ausf, "AUSF", "AUSF"),
            (NfType::Nef, "NEF", "NEF"),
            (NfType::Pcf, "PCF", "PCF"),
            (NfType::Smsf, "SMSF", "SMSF"),
            (NfType::Nssf, "NSSF", "NSSF"),
            (NfType::Udr, "UDR", "UDR"),
            (NfType::Lmf, "LMF", "LMF"),
            (NfType::Gmlc, "GMLC", "GMLC"),
            (NfType::FiveGEir, "5G_EIR", "FIVE_G_EIR"),
            (NfType::Sepp, "SEPP", "SEPP"),
            (NfType::Upf, "UPF", "UPF"),
            (NfType::N3iwf, "N3IWF", "N3IWF"),
            (NfType::Af, "AF", "AF"),
            (NfType::Udsf, "UDSF", "UDSF"),
            (NfType::Bsf, "BSF", "BSF"),
            (NfType::Chf, "CHF", "CHF"),
            (NfType::Nwdaf, "NWDAF", "NWDAF"),
            (NfType::Pcscf, "PCSCF", "PCSCF"),
            (NfType::Cbcf, "CBCF", "CBCF"),
            (NfType::Hss, "HSS", "HSS"),
            (NfType::Ucmf, "UCMF", "UCMF"),
            (NfType::Scp, "SCP", "SCP"),
            (NfType::Nssaaf, "NSSAAF", "NSSAAF"),
            (NfType::Mfaf, "MFAF", "MFAF"),
            (NfType::Mbsmf, "MB_SMF", "MBSMF"),
            (NfType::Mbstf, "MBSTF", "MBSTF"),
            (NfType::Panf, "PANF", "PANF"),
            (NfType::Tsctsf, "TSCTSF", "TSCTSF"),
            (NfType::Easdf, "EASDF", "EASDF"),
            (NfType::Ees, "EES", "EES"),
            (NfType::Dccf, "DCCF", "DCCF"),
            (NfType::Nsacf, "NSACF", "NSACF"),
            (NfType::Pkmf, "PKMF", "PKMF"),
            (NfType::Mnpf, "MNPF", "MNPF"),
            (NfType::Smsf5G, "SMSF_5G", "SMSF5_G"),
        ];
        for (t, name, wire) in PINNED {
            assert_eq!(t.to_str(), *name, "{t:?}");
            assert_eq!(
                serde_json::to_string(t).unwrap(),
                format!("\"{wire}\""),
                "{t:?}"
            );
            assert_ne!(*t, NfType::Senf);
        }
    }

    /// #1680: the MB-SMF's NFType is `MB_SMF` (TS 29.510 §6.1.6.3.3,
    /// TS29510_Nnrf_NFManagement.yaml NFType enum), which mbsmfd registers. All
    /// three parsers take it, and the `MBSMF` this tree used to emit is still
    /// accepted on input (a stored profile or a peer of an older build); it is
    /// never emitted.
    ///
    /// REVERT-VERIFIED: with `to_str` back to "MBSMF", the first assertion fails.
    #[test]
    fn the_mb_smf_is_spelled_as_ts_29510_spells_it_1680() {
        assert_eq!(NfType::Mbsmf.to_str(), "MB_SMF");
        for spelling in ["MB_SMF", "mb_smf", "MBSMF"] {
            assert_eq!(
                NfType::from_nf_type_str(spelling),
                Some(NfType::Mbsmf),
                "{spelling}"
            );
        }
        assert_eq!(NfType::from_name("MB_SMF"), Some(NfType::Mbsmf));
        assert_eq!(NfType::from_name("MBSMF"), Some(NfType::Mbsmf));
        assert_ne!(NfType::Mbsmf.to_str(), NfType::Smf.to_str());
    }

    /// Issue #23: the TSCTSF service name round-trips through the enum
    /// (acceptance criterion; the SCP routes by this wire string).
    #[test]
    fn test_ntsctsf_service_name_round_trip() {
        assert_eq!(
            SbiServiceType::NtsctsfTimeSynchronization.to_name(),
            "ntsctsf-time-synchronization"
        );
        assert_eq!(
            SbiServiceType::from_name("ntsctsf-time-synchronization"),
            Some(SbiServiceType::NtsctsfTimeSynchronization)
        );
        assert_eq!(NfType::Tsctsf.to_str(), "TSCTSF");
    }

    #[test]
    fn test_service_type_conversion() {
        assert_eq!(SbiServiceType::NnrfNfm.to_name(), "nnrf-nfm");
        assert_eq!(
            SbiServiceType::from_name("nnrf-nfm"),
            Some(SbiServiceType::NnrfNfm)
        );
        assert_eq!(SbiServiceType::from_name("invalid"), None);
    }

    #[test]
    fn test_uri_scheme() {
        assert_eq!(UriScheme::Http.as_str(), "http");
        assert_eq!(UriScheme::Https.as_str(), "https");
        assert_eq!(UriScheme::Http.default_port(), 80);
        assert_eq!(UriScheme::Https.default_port(), 443);
    }

    #[test]
    fn test_nf_type_server_token() {
        // sbi-02/sbi-03: the server/user-agent token is the TS 29.510
        // uppercase NF-type enumeration value.
        assert_eq!(NfType::Smf.as_server_token(), "SMF");
        assert_eq!(NfType::Scp.as_server_token(), "SCP");
        assert_eq!(NfType::Sepp.as_server_token(), "SEPP");
        assert_eq!(NfType::FiveGEir.as_server_token(), "5G_EIR");
        // The token combines with an identity as `<token>-<id>`.
        let header = format!("{}-{}", NfType::Smf.as_server_token(), "54804518-abcd");
        assert_eq!(header, "SMF-54804518-abcd");
    }

    #[test]
    fn test_app_error_conversion() {
        assert_eq!(SbiAppError::ContextNotFound.to_str(), "CONTEXT_NOT_FOUND");
        assert_eq!(
            SbiAppError::from_str("CONTEXT_NOT_FOUND"),
            Some(SbiAppError::ContextNotFound)
        );
    }
}
