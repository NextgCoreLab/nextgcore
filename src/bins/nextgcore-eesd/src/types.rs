//! EES Edge Enabler Layer data model (TS 29.558 / TS 24.558).
//!
//! camelCase serde structs for the `eees-easregistration` service API. These
//! replace the bespoke flat JSON shape the EES previously parsed. Field naming
//! follows `TS29558_Eees_EASRegistration.yaml`.
//!
//! `EASProfile` carries every member of its schema (#2317). Leaf types from
//! other specs (cell and tracking-area identities, geographic areas, PLMN
//! identities, ...) are carried as `serde_json::Value` and compared as such.

use crate::ue_position::UePosition;
use serde::{Deserialize, Serialize};

/// TS 29.558 §8.1.5.2.2 `EASRegistration`.
///
/// `easProf` is mandatory; `expTime` and `suppFeat` are optional/conditional.
/// `registrationId` is a server-assigned, read-only resource identifier
/// (TS 29.558 §5.2.2.2) carried in the response body and `Location` header — it
/// is distinct from the consumer-provided immutable `easProf.easId` (eesd-03).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EasRegistration {
    /// EAS profile (mandatory).
    pub eas_prof: EasProfile,
    /// Registration expiration time (optional; absent ⇒ never expires).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_time: Option<String>,
    /// Supported features bitmask string (conditional, TS 29.558 §7.8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
    /// Server-minted resource identifier (read-only; never supplied by the
    /// consumer). Populated on registration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<String>,
}

/// TS 29.558 §8.1.5.2.3 `EASProfile` (`TS29558_Eees_EASRegistration.yaml`
/// `EASProfile`): every member of the schema. Required: `easId`, `endPt`;
/// `type`/`flexEasType` and `status`/`statusVal` are mutually exclusive
/// ([`EasProfile::validate`]).
///
/// #2317/#2318: the profile is what discovery returns and what its filters
/// and notifications compare, so a member dropped here was invisible to both.
/// Members whose types come from other specs and that nothing here compares
/// (`PlmnIdNid`, `RouteToLocation`, `AssociatedDevice`, `EASBdlReqs`) are kept
/// as JSON values, which round-trips them unchanged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasProfile {
    /// EAS application identifier (URI/FQDN). Mandatory, consumer-provided,
    /// immutable (TS 29.558 §8.1.5.2.3, lines 6953-6956).
    pub eas_id: String,
    /// EAS endpoint (mandatory).
    pub end_pt: EndPoint,
    /// `allowedPlmnId` — a PLMN (`PlmnIdNid`) allowed to use the EAS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_plmn_id: Option<serde_json::Value>,
    /// `allowedPlmnIds` — the PLMNs (`PlmnIdNid`) allowed to use the EAS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_plmn_ids: Option<Vec<serde_json::Value>>,
    /// `easBdlInfos` — the EAS bundles the EAS belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_bdl_infos: Option<Vec<EasBundleInfo>>,
    /// Application client identifiers served by this EAS (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ac_ids: Option<Vec<String>>,
    /// EAS provider identifier (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prov_id: Option<String>,
    /// EAS category (`EASCategory`: `UAS`, `V2X`, `APP_ENABLER`, `OTHER`;
    /// open). Wire field name is `type`.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub eas_type: Option<String>,
    /// EAS type with a flexible value set (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flex_eas_type: Option<String>,
    /// `scheds` — the availability schedule (`ScheduledCommunicationTime`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheds: Option<Vec<ScheduledCommunicationTime>>,
    /// Service area the EAS serves (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_area: Option<ServiceArea>,
    /// Service KPIs (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_kpi: Option<EasServiceKpi>,
    /// `permLvl` — the service permission levels the EAS supports
    /// (`PermissionLevel`: `TRIAL`, `GOLD`, `SILVER`, `OTHER`; open).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perm_lvl: Option<Vec<String>>,
    /// `easFeats` — service features.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_feats: Option<Vec<String>>,
    /// `appLocs` — DNAIs and N6 traffic information (`RouteToLocation`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_locs: Option<Vec<serde_json::Value>>,
    /// `svcContSupp` — supported ACR scenarios.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_cont_supp: Option<Vec<String>>,
    /// `svcContSuppExt1` — the bundles for which the EAS handles bundled
    /// coordinated ACRs; only together with `svcContSupp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_cont_supp_ext1: Option<Vec<EasBundleInfo>>,
    /// `transContSupp` — seamless transport-layer service continuity support.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trans_cont_supp: Option<TransContSuppDetails>,
    /// `avlRep` — the availability reporting period (`DurationSec`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avl_rep: Option<u64>,
    /// `status` — free-text EAS status; never together with `statusVal`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// `statusVal` — the `EASStatus` enumeration (`ENABLED`, `DISABLED`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_val: Option<String>,
    /// `genCtxDur` — the application context generation duration
    /// (`DurationSec`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gen_ctx_dur: Option<u64>,
    /// `easSyncSupp` — content synchronization between EASs is supported
    /// (default `false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_sync_supp: Option<bool>,
    /// `assoDevList` — devices associated with the UE (`AssociatedDevice`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asso_dev_list: Option<Vec<serde_json::Value>>,
}

/// `EASBundleInfo` (`TS29558_Eees_EASRegistration.yaml`): `bdlType`
/// required, and at least one of `bdlId`/`easIdsList`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasBundleInfo {
    /// `BdlType` (`DIRECT`, `PROXY`; open).
    pub bdl_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bdl_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_ids_list: Option<Vec<String>>,
    /// `EASBdlReqs` (kept as JSON).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_bdl_reqs: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_eas_id: Option<String>,
}

impl EasBundleInfo {
    /// The yaml's `anyOf: [required: [bdlId], required: [easIdsList]]`.
    fn validate(&self) -> Result<(), String> {
        if self.bdl_type.trim().is_empty() {
            return Err("EASBundleInfo.bdlType is empty".into());
        }
        let has_id = self.bdl_id.as_deref().is_some_and(|i| !i.trim().is_empty());
        let has_list = self.eas_ids_list.as_ref().is_some_and(|l| !l.is_empty());
        if !has_id && !has_list {
            return Err("EASBundleInfo carries neither bdlId nor easIdsList".into());
        }
        Ok(())
    }
}

/// `TransContSuppDetails` (`TS29558_Eees_EASRegistration.yaml`):
/// `transProtocs` (`TransportProtocol`: `QUIC`, `TCP`, `TCP_TLS`; open)
/// required.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TransContSuppDetails {
    pub trans_protocs: Vec<String>,
}

/// TS 29.122 `ScheduledCommunicationTime`: the days (`DayOfWeek`, 1 = Monday
/// .. 7 = Sunday; absent = every day) and the time of day (`TimeOfDay`,
/// `hh:mm:ss` with an optional UTC offset; absent start = 00:00, absent end
/// = 24:00) at which the EAS is available.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledCommunicationTime {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_of_week: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_of_day_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_of_day_end: Option<String>,
}

impl EasProfile {
    /// The schema constraints serde does not enforce (`EASProfile` `allOf`
    /// and the `EASBundleInfo` `anyOf`). `Err` is the 400 detail.
    pub fn validate(&self) -> Result<(), String> {
        if self.eas_type.is_some() && self.flex_eas_type.is_some() {
            return Err("easProf.type and easProf.flexEasType are mutually exclusive".into());
        }
        if self.status.is_some() && self.status_val.is_some() {
            return Err("easProf.status and easProf.statusVal are mutually exclusive".into());
        }
        if self.svc_cont_supp_ext1.is_some() && self.svc_cont_supp.is_none() {
            return Err("easProf.svcContSuppExt1 is present without svcContSupp".into());
        }
        for b in self
            .eas_bdl_infos
            .iter()
            .chain(self.svc_cont_supp_ext1.iter())
            .flatten()
        {
            b.validate().map_err(|e| format!("easProf: {e}"))?;
        }
        for s in self.scheds.iter().flatten() {
            if s.days_of_week
                .iter()
                .flatten()
                .any(|d| !(1..=7).contains(d))
                || [&s.time_of_day_start, &s.time_of_day_end]
                    .into_iter()
                    .flatten()
                    .any(|t| parse_time_of_day(t).is_none())
            {
                return Err("easProf.scheds carries an invalid DayOfWeek or TimeOfDay".into());
            }
        }
        Ok(())
    }
}

/// TS 29.122 `TimeOfDay` (`hh:mm:ss`, optionally with a `Z` or `±hh:mm`
/// offset) as seconds after midnight UTC, in `-86400..2*86400`.
pub(crate) fn parse_time_of_day(t: &str) -> Option<i64> {
    let (clock, offset) = match t.find(['+', '-', 'Z']) {
        Some(i) => (&t[..i], &t[i..]),
        None => (t, ""),
    };
    let mut parts = clock.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let sec: f64 = parts.next().map_or(Some(0.0), |x| x.parse().ok())?;
    if parts.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&m)
        || !(0.0..61.0).contains(&sec)
    {
        return None;
    }
    let off = match offset {
        "" | "Z" => 0,
        o => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let (oh, om) = o[1..].split_once(':')?;
            let (oh, om): (i64, i64) = (oh.parse().ok()?, om.parse().ok()?);
            if !(0..24).contains(&oh) || !(0..60).contains(&om) {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        }
    };
    Some(h * 3600 + m * 60 + sec as i64 - off)
}

/// `EASStatus` value reported for an EAS that is no longer available.
pub const EAS_STATUS_DISABLED: &str = "DISABLED";

impl EasProfile {
    /// #2317: this profile as reported to a discovery subscriber once the EAS
    /// has gone (deregistered or expired): `statusVal` `DISABLED`, and no
    /// free-text `status` (the two are mutually exclusive).
    ///
    /// An interpretation: TS 23.558 makes EAS Status optional (§8.2.4) and does
    /// not say how a removal is reported, but `EasDiscoveryNotification` must
    /// carry at least one `DiscoveredEas` (yaml `minItems: 1`), so the removed
    /// profile is sent, marked so it cannot be mistaken for an available EAS.
    pub fn as_disabled(&self) -> EasProfile {
        let mut p = self.clone();
        p.status = None;
        p.status_val = Some(EAS_STATUS_DISABLED.to_string());
        p
    }

    /// Whether `statusVal` says that the EAS cannot be used.
    pub fn is_disabled(&self) -> bool {
        self.status_val.as_deref() == Some(EAS_STATUS_DISABLED)
    }

    /// Whether the EAS status (`status`/`statusVal`) differs between `self`
    /// and `other`.
    fn status_differs(&self, other: &EasProfile) -> bool {
        self.status != other.status || self.status_val != other.status_val
    }
}

/// Common `EndPoint` type (TS 29.558). One of `uri`/`fqdn`/`ipv4Addrs`/
/// `ipv6Addrs` must be present.
///
/// The schema (`TS29558_Eees_EASRegistration.yaml:506-530`) has exactly these
/// four members, and no port (#1540): a non-default port travels in `uri`. A
/// received `port` member is not an `EndPoint` attribute and is ignored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EndPoint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_addrs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_addrs: Option<Vec<String>>,
}

impl EndPoint {
    /// True when no address form (uri/fqdn/ipv4/ipv6) is set — an `EndPoint`
    /// that carries no reachable address is not a valid mandatory IE.
    pub fn is_empty(&self) -> bool {
        self.uri.is_none()
            && self.fqdn.is_none()
            && self.ipv4_addrs.as_ref().is_none_or(|v| v.is_empty())
            && self.ipv6_addrs.as_ref().is_none_or(|v| v.is_empty())
    }

    /// Whether `self` and `other` name the same server: an equal `uri`, an
    /// equal `fqdn`, or a shared IPv4/IPv6 address.
    ///
    /// Field-for-field equality would be too strict: an `EndPoint` may list
    /// any of its address forms (`TS29558_Eees_EASRegistration.yaml:506-530`),
    /// so one peer can name a server by FQDN and another by the same FQDN plus
    /// its addresses.
    pub fn shares_address(&self, other: &EndPoint) -> bool {
        fn same(a: &Option<String>, b: &Option<String>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a == b)
        }
        fn overlap(a: &Option<Vec<String>>, b: &Option<Vec<String>>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a.iter().any(|x| b.contains(x)))
        }
        same(&self.uri, &other.uri)
            || same(&self.fqdn, &other.fqdn)
            || overlap(&self.ipv4_addrs, &other.ipv4_addrs)
            || overlap(&self.ipv6_addrs, &other.ipv6_addrs)
    }
}

/// `EASServiceKPI` (TS 29.558 §8.1.5.x) — every member of the schema.
///
/// The members below whose key `rename_all` would not derive correctly carry an
/// explicit `rename` to their key in `TS29558_Eees_EASRegistration.yaml`
/// EASServiceKPI (l.429-448). Three Rust names (`availability`, `avl_stor`,
/// `con_bdwth`) used to serialise as keys the schema does not have
/// (`availability`, `avlStor`, `conBdwth`), so conformant registrations never
/// populated them (#1388). The
/// old keys are not accepted: eesd keeps no persisted EAS state that could hold
/// them, and no emitter in nextgcore or nextgsim produces them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasServiceKpi {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_req_rate: Option<u32>,
    /// Maximum response time the EAS advertises, in **milliseconds**
    /// (TS 29.558 `maxRespTime`, `29558-j70.txt` l.7695-7698).
    #[serde(rename = "maxRespTime", skip_serializing_if = "Option::is_none")]
    pub max_resp_time_ms: Option<u32>,
    /// Advertised percentage of time the EAS is available, 0..=100 (`avail`).
    #[serde(rename = "avail", skip_serializing_if = "Option::is_none")]
    pub avail: Option<u32>,
    /// Available compute (TS 29.558 `avlComp`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avl_comp: Option<u32>,
    /// Available graphical compute (`avlGraComp`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avl_gra_comp: Option<u32>,
    /// Available memory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avl_mem: Option<u32>,
    /// Available storage (`avlStrg`).
    #[serde(rename = "avlStrg", skip_serializing_if = "Option::is_none")]
    pub avl_strg: Option<u32>,
    /// Connection bandwidth (`connBand`, a `BitRate` string, e.g. "100 Mbps").
    #[serde(rename = "connBand", skip_serializing_if = "Option::is_none")]
    pub conn_band: Option<String>,
}

/// TS 29.558 `ServiceArea` (`TS29558_Eecs_EESRegistration.yaml`): a
/// topological and/or a geographical service area.
///
/// #2317: this was a flat `{tais, ncgis, geoArea}` the schema does not have,
/// so a conformant `svcArea` deserialised to an empty area and was stored as
/// one. The leaf types (`Ecgi`, `Ncgi`, `Tai`, `PlmnIdNid`, `GeographicArea`,
/// `CivicAddress`) are kept as JSON values and compared as such.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServiceArea {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_serv_ar: Option<TopologicalServiceArea>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_serv_ar: Option<GeographicalServiceArea>,
}

impl ServiceArea {
    /// Whether the cell of a UE is needed to compare it with `areas`. `None` if none of them
    /// is topological: no location is needed.
    pub fn cell_needed<'a>(areas: impl IntoIterator<Item = &'a Self>) -> Option<bool> {
        let topological = areas.into_iter().filter_map(|a| a.top_serv_ar.as_ref());
        topological
            .map(|a| a.ncgis.is_some() || a.ecgis.is_some())
            .reduce(|one, other| one || other)
    }
}

/// TS 29.558 `TopologicalServiceArea`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TopologicalServiceArea {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecgis: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ncgis: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tais: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plmn_ids: Option<Vec<serde_json::Value>>,
}

/// TS 29.558 `GeographicalServiceArea`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct GeographicalServiceArea {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_ars: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub civic_addrs: Option<Vec<serde_json::Value>>,
}

/// Whether two optional lists of opaque JSON leaves share an element.
fn lists_overlap(x: &Option<Vec<serde_json::Value>>, y: &Option<Vec<serde_json::Value>>) -> bool {
    match (x, y) {
        (Some(x), Some(y)) => x.iter().any(|e| y.contains(e)),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// eesd-05: EAS Discovery request/response/filter model (TS 24.558 §5.3).
// ---------------------------------------------------------------------------

/// TS 24.558 `EasDiscoveryReq` — body of `GetEASDiscInfo`
/// (`POST .../eas-profiles/request-discovery`).
///
/// `requestorId` is mandatory; `ueId`, `easDiscoveryFilter`, `locInf` and
/// `suppFeat` are optional.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoveryReq {
    /// Identifier of the entity requesting discovery (mandatory).
    pub requestor_id: RequestorId,
    /// Target UE identifier (GPSI/SUPI, optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_id: Option<String>,
    /// Discovery filter (optional; absent ⇒ return all served EASs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_discovery_filter: Option<EasDiscoveryFilter>,
    /// The location of the UE, a TS 29.122 `LocationInfo`
    /// ([`crate::ue_position::UePosition::of_location_info`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loc_inf: Option<serde_json::Value>,
    /// Supported features (optional, TS 29.558 §7.8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
    /// `easIntTrigSup` (EdgeApp_2, `TS24558_Eees_EASDiscovery.yaml:363-369`):
    /// whether the EES should trigger the instantiation of a matching EAS
    /// (TS 24.558 §5.3.2.2.2 e) 1)). Read only by the nextgsim#472 demo
    /// (d443b-eas-lifecycle); otherwise accepted and ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_int_trig_sup: Option<bool>,
}

/// TS 24.558 `RequestorId` (Table 6.3.5.2.13-1): who asks, an object with exactly one of
/// `eesId`, `easId` and `eecId`. The plain string that nextgsim sends is taken too, and does
/// not say which of them it is.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", try_from = "serde_json::Value")]
pub enum RequestorId {
    EesId(String),
    EasId(String),
    EecId(String),
    #[serde(untagged)]
    Plain(String),
}

impl RequestorId {
    /// The identifier, whoever's it is.
    pub fn id(&self) -> &str {
        let (Self::EesId(id) | Self::EasId(id) | Self::EecId(id) | Self::Plain(id)) = self;
        id
    }
}

impl TryFrom<serde_json::Value> for RequestorId {
    type Error = &'static str;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        type Kind = fn(String) -> RequestorId;
        let kinds: [(&str, Kind); 3] = [
            ("eesId", Self::EesId),
            ("easId", Self::EasId),
            ("eecId", Self::EecId),
        ];
        let mut given = match value {
            serde_json::Value::String(id) => vec![(id.into(), Self::Plain as Kind)],
            serde_json::Value::Object(mut members) => kinds
                .into_iter()
                .filter_map(|(name, kind)| Some((members.remove(name)?, kind)))
                .collect(),
            _ => Vec::new(),
        };
        match (given.pop(), given.is_empty()) {
            (Some((serde_json::Value::String(id), kind)), true) if !id.trim().is_empty() => {
                Ok(kind(id))
            }
            _ => Err("not exactly one of eesId, easId and eecId with an identifier"),
        }
    }
}

/// TS 24.558 `EasDiscoveryFilter` (§6.2.2.2).
///
/// #105: `easChars` is an ARRAY with `minItems: 1`
/// (`TS24558_Eees_EASDiscovery.yaml:527`). It was modelled as a single object and
/// documented as a "bounded scope simplification", which meant a conformant
/// discovery body carrying `easChars: [...]` failed serde and was rejected with
/// `400 MANDATORY_IE_MISSING` at the door -- so the surface was matched-sim only.
///
/// A single object is still ACCEPTED on the wire (see [`one_or_many`]) because the
/// matched simulator sends one and breaking it would trade a conformance defect for
/// a regression. Serialisation always emits the array, so this EES's own output is
/// conformant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoveryFilter {
    /// `easChars` — array, `minItems: 1`. Several entries are OR-combined: each is
    /// an independent set of characteristics a candidate EAS may satisfy.
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub eas_chars: Vec<EasCharacteristics>,
    /// `acChars` — array, `minItems: 1` (yaml:519). Never parsed before #105.
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ac_chars: Vec<AcCharacteristics>,
    /// `appGroupProfile` (yaml:525). Never parsed before #105.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_group_profile: Option<AppGroupProfile>,
}

/// `AppGroupProfile` (`TS24558_Eecs_ServiceProvisioning.yaml:513-531`) — the
/// common-EAS application group a discovering EEC is asking about.
///
/// `appGrpId` and `easId` are both REQUIRED (yaml:529-531), which is why they are
/// not `Option`: a body naming this member without them is invalid, and accepting
/// it would give discovery a filter with nothing to filter on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppGroupProfile {
    /// The application group uniquely identifying the UEs using the application.
    pub app_grp_id: String,
    /// Application identifier of the EAS serving the group.
    pub eas_id: String,
    /// End-to-end response time the group requires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2e_resp_time: Option<u32>,
    /// Expected service area (passthrough; `LocationArea5G` is deferred).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_svc_area: Option<serde_json::Value>,
}

impl AppGroupProfile {
    /// Whether `eas` can serve this application group.
    ///
    /// Narrows on `easId` — the group's own mandatory EAS identifier — and on
    /// `e2eRespTime` when the EAS advertises a `maxRespTime` to compare it with.
    ///
    /// `appGrpId` is NOT cross-checked against the `eees-cea` declared-common-EAS
    /// store: this is a pure predicate over one `EasProfile`, and making discovery
    /// depend on a `POST /declare` having happened would hide every EAS in a
    /// deployment that does not use common EASs at all.
    pub fn matches(&self, eas: &EasProfile) -> bool {
        if self.eas_id != eas.eas_id {
            return false;
        }
        match (
            self.e2e_resp_time,
            eas.svc_kpi.as_ref().and_then(|k| k.max_resp_time_ms),
        ) {
            (Some(want), Some(have)) => have <= want,
            _ => true,
        }
    }
}

/// Deserialise either a single object or an array of them into a `Vec`.
///
/// #105: this is what lets the conformant array shape be accepted WITHOUT rejecting
/// the single-object body the matched simulator sends. Both are read; only the array
/// is written.
///
/// #2318: the JSON shape decides, not trial and error. An untagged `One(T) |
/// Many(Vec<T>)` tried `One` first, and serde derives a struct from a JSON
/// array too (positionally), so `[{"acId":"x"}]` became ONE `AcCharacteristics`
/// whose `acProf` was that element: the non-conformant flat shape was accepted
/// in an array. An array is now only ever read as the list it is.
fn one_or_many<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    use serde::de::Error;
    match serde_json::Value::deserialize(de)? {
        v @ serde_json::Value::Array(_) => serde_json::from_value(v).map_err(D::Error::custom),
        v => serde_json::from_value(v)
            .map(|one| vec![one])
            .map_err(D::Error::custom),
    }
}

/// TS 24.558 `ACCharacteristics` (Table 6.3.5.2.11-1,
/// `TS24558_Eees_EASDiscovery.yaml:655-662`) — the AC-side discovery
/// criteria: `{acProf: ACProfile}`, `acProf` mandatory.
///
/// #105: absent entirely before, so a conformant filter naming `acChars` was
/// rejected. #2318: then modelled flat as `{acId?, acType?}`, which is not the
/// spec shape: a conformant `{"acProf":{"acId":"x"}}` parsed as an entry with
/// no `acId`, which matched every EAS, so the AC filter was silently ignored.
/// The flat shape is not accepted (`acProf` is required): no consumer sends it
/// (nextgsim does not use this filter), and accepting it would keep a body
/// the spec does not define.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AcCharacteristics {
    /// The AC's profile (`ACProfile`, `TS24558_Eees_EECRegistration.yaml:302`;
    /// `acId` mandatory).
    pub ac_prof: crate::eec::AcProfile,
}

impl AcCharacteristics {
    /// Whether `eas` can serve the AC this entry profiles.
    ///
    /// - `acProf.acId` against the EAS profile's `acIds`. An EAS profile with
    ///   no AC list matches any `acId`: TS 23.558 §8.2.4 makes `ACID(s)`
    ///   optional, so treating absence as "permits nothing" would hide every
    ///   EAS from a conformant filter.
    /// - `acProf.eass`, when present: the EAS is one the AC names, and it
    ///   suffices that entry's `minimumReqSvcKPIs` — the rule TS 24.558
    ///   §5.2.2.2 step 1 ii) applies to the same `ACProfile` at EEC
    ///   registration.
    ///
    /// `acType` is not matched: an `EASProfile` has no AC type to compare it
    /// with (its `type` is the EAS category), and inventing a comparison would
    /// drop EASes the AC can use.
    pub fn matches(&self, eas: &EasProfile) -> bool {
        let prof = &self.ac_prof;
        let ac_ok = match &eas.ac_ids {
            Some(ids) if !ids.is_empty() => ids.contains(&prof.ac_id),
            _ => true,
        };
        let eass_ok = prof
            .eass
            .as_deref()
            .filter(|e| !e.is_empty())
            .is_none_or(|wanted| {
                wanted.iter().any(|d| {
                    d.eas_id == eas.eas_id
                        && crate::context::eas_suffices_kpis(eas, d.minimum_req_svc_kpis.as_ref())
                })
            });
        ac_ok && eass_ok
    }
}

impl EasDiscoveryFilter {
    /// #2318: what serde cannot enforce — every `acChars[].acProf` names its
    /// AC (`acId` is mandatory and an empty one identifies nothing), and every
    /// `easChars` entry is usable ([`EasCharacteristics::validate`]). `Err` is
    /// the 400 cause and detail.
    pub fn validate(&self) -> Result<(), (&'static str, String)> {
        if self
            .ac_chars
            .iter()
            .any(|c| c.ac_prof.ac_id.trim().is_empty())
        {
            return Err((
                cause::MANDATORY_IE_MISSING,
                "Mandatory IE acChars[].acProf.acId is empty".into(),
            ));
        }
        for c in &self.eas_chars {
            c.validate()
                .map_err(|d| (cause::OPTIONAL_IE_INCORRECT, format!("easChars: {d}")))?;
        }
        Ok(())
    }

    /// Whether it says itself where the EAS must serve, which need not be where the UE is
    /// now, as on the expected route of the UE (TS 23.558 §8.5.2.2).
    pub fn names_an_area(&self) -> bool {
        let group = self.app_group_profile.as_ref();
        self.eas_chars.iter().any(|c| c.svc_area.is_some())
            || group.is_some_and(|g| g.expected_svc_area.is_some())
    }

    /// True when `eas` satisfies this filter.
    ///
    /// `easChars` and `acChars` are each OR-combined internally (any entry may
    /// match) and AND-combined with each other, which is what an array of
    /// alternative characteristic sets means. An empty array matches all, so an
    /// absent filter member is not a filter that excludes everything.
    pub fn matches(&self, eas: &EasProfile) -> bool {
        let eas_ok = self.eas_chars.is_empty() || self.eas_chars.iter().any(|c| c.matches(eas));
        let ac_ok = self.ac_chars.is_empty() || self.ac_chars.iter().any(|c| c.matches(eas));
        let grp_ok = self
            .app_group_profile
            .as_ref()
            .is_none_or(|p| p.matches(eas));
        eas_ok && ac_ok && grp_ok
    }
}

/// TS 24.558 `EasCharacteristics` (Table 6.3.5.2.7-1,
/// `TS24558_Eees_EASDiscovery.yaml`) — the characteristics a required EAS
/// has (TS 23.558 Table 8.5.3.2-2 "List of EAS characteristics").
///
/// #2317/#2318: only `easId`, `easType` and `svcArea` were read, and two of
/// them wrongly: `easType` (the flexible type) was compared with the EAS
/// category `type`, with `type` accepted as an alias the schema does not
/// have, and `svcArea` was read as a `ServiceArea` instead of the
/// `LocationArea5G` it is. Every member is now read and every one an
/// `EASProfile` member answers is matched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasCharacteristics {
    /// `easId` — the EAS application identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_id: Option<String>,
    /// `appGrpId` — read, not matched: an `EASProfile` has no application
    /// group (see [`AppGroupProfile::matches`] for why the declared-common-EAS
    /// store is not consulted either).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_grp_id: Option<String>,
    /// `easSyncInd` — content synchronization between EASs is required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_sync_ind: Option<bool>,
    /// `easProvId` — the EAS provider (`EASProfile.provId`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_prov_id: Option<String>,
    /// `stdEasType` — the standardized EAS category (`EASProfile.type`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub std_eas_type: Option<String>,
    /// `easType` — the flexible EAS type (`EASProfile.flexEasType`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_type: Option<String>,
    /// `easSched` — when the EAS must be available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_sched: Option<TimeWindow>,
    /// `svcArea` — where the EAS service must be available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_area: Option<LocationArea5G>,
    /// `easSvcContinuity` — the ACR scenarios required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_svc_continuity: Option<Vec<String>>,
    /// `svcPermLevel` — the required service permission level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_perm_level: Option<String>,
    /// `svcFeats` — the required service features.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_feats: Option<Vec<String>>,
    /// `easBundleInfo` — the EAS bundle the EAS belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_bundle_info: Option<EasBundleInfo>,
}

/// TS 29.122 `TimeWindow`: `startTime` and `stopTime` (`DateTime`), both
/// required.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TimeWindow {
    pub start_time: String,
    pub stop_time: String,
}

/// TS 29.122 `LocationArea5G`: geographic areas, civic addresses and/or
/// network area information. Leaves are JSON values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct LocationArea5G {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geographic_areas: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub civic_addresses: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nw_area_info: Option<NetworkAreaInfo>,
}

/// TS 29.554 `NetworkAreaInfo`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAreaInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecgis: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ncgis: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub g_ran_node_ids: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tais: Option<Vec<serde_json::Value>>,
}

impl EasCharacteristics {
    /// What serde cannot enforce. `Err` is the 400 detail.
    pub fn validate(&self) -> Result<(), String> {
        if *self == EasCharacteristics::default() {
            // TS 23.558 Table 8.5.3.2-2 NOTE 3.
            return Err("an entry must carry at least one characteristic".into());
        }
        if self.std_eas_type.is_some() && self.eas_type.is_some() {
            // Table 6.3.5.2.7-1 NOTE 2.
            return Err("stdEasType and easType are mutually exclusive".into());
        }
        if let Some(w) = &self.eas_sched {
            match (
                parse_rfc3339_to_epoch(&w.start_time),
                parse_rfc3339_to_epoch(&w.stop_time),
            ) {
                (Some(a), Some(b)) if a <= b => {}
                _ => return Err("easSched is not a valid TimeWindow".into()),
            }
        }
        if self.svc_feats.as_ref().is_some_and(|f| f.is_empty()) {
            return Err("svcFeats is empty".into());
        }
        if let Some(b) = &self.eas_bundle_info {
            b.validate()?;
        }
        Ok(())
    }

    /// AND-combine each present criterion against `eas`.
    pub fn matches(&self, eas: &EasProfile) -> bool {
        let eq = |want: &Option<String>, have: &Option<String>| {
            want.as_ref().is_none_or(|w| have.as_ref() == Some(w))
        };
        if self.eas_id.as_ref().is_some_and(|id| *id != eas.eas_id)
            || !eq(&self.eas_prov_id, &eas.prov_id)
            || !eq(&self.std_eas_type, &eas.eas_type)
            || !eq(&self.eas_type, &eas.flex_eas_type)
        {
            return false;
        }
        // Synchronization required: the EAS must support it (default false).
        if self.eas_sync_ind == Some(true) && eas.eas_sync_supp != Some(true) {
            return false;
        }
        if let Some(w) = &self.eas_sched {
            if !schedule_covers(eas.scheds.as_deref(), w) {
                return false;
            }
        }
        if let Some(area) = &self.svc_area {
            if !eas
                .svc_area
                .as_ref()
                .is_some_and(|a| location_in_area(area, a))
            {
                return false;
            }
        }
        // Every required ACR scenario must be one the EAS supports.
        if let Some(need) = self.eas_svc_continuity.as_deref() {
            let have = eas.svc_cont_supp.as_deref().unwrap_or_default();
            if !need.iter().all(|s| have.contains(s)) {
                return false;
            }
        }
        if let Some(lvl) = &self.svc_perm_level {
            if !eas.perm_lvl.as_ref().is_some_and(|l| l.contains(lvl)) {
                return false;
            }
        }
        if let Some(feats) = &self.svc_feats {
            let have = eas.eas_feats.as_deref().unwrap_or_default();
            if !feats.iter().all(|f| have.contains(f)) {
                return false;
            }
        }
        if let Some(want) = &self.eas_bundle_info {
            if !eas
                .eas_bdl_infos
                .iter()
                .flatten()
                .any(|b| bundle_is(b, want))
            {
                return false;
            }
        }
        true
    }
}

/// Whether the EAS bundle `have` is the one `want` describes: the same type,
/// the same `bdlId` when `want` names one, and the same EASIDs (as a set) when
/// `want` lists them.
fn bundle_is(have: &EasBundleInfo, want: &EasBundleInfo) -> bool {
    let same_set = |a: &[String], b: &[String]| {
        a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
    };
    have.bdl_type == want.bdl_type
        && want
            .bdl_id
            .as_ref()
            .is_none_or(|id| have.bdl_id.as_ref() == Some(id))
        && want.eas_ids_list.as_deref().is_none_or(|ids| {
            have.eas_ids_list
                .as_deref()
                .is_some_and(|h| same_set(h, ids))
        })
}

/// Whether the required location `want` (`LocationArea5G`) is within the
/// EAS's service area: a shared cell (ECGI/NCGI) or TAI with its topological
/// area, or a shared geographic area or civic address with its geographical
/// area. Leaves are compared as JSON values, as everywhere in this model.
fn location_in_area(want: &LocationArea5G, area: &ServiceArea) -> bool {
    let top = match (&want.nw_area_info, &area.top_serv_ar) {
        (Some(n), Some(t)) => {
            lists_overlap(&n.tais, &t.tais)
                || lists_overlap(&n.ncgis, &t.ncgis)
                || lists_overlap(&n.ecgis, &t.ecgis)
        }
        _ => false,
    };
    let geo = area.geo_serv_ar.as_ref().is_some_and(|g| {
        lists_overlap(&want.geographic_areas, &g.geo_ars)
            || lists_overlap(&want.civic_addresses, &g.civic_addrs)
    });
    top || geo
}

/// Whether an EAS with availability schedule `scheds` is available for the
/// whole of `window` ("Required availability schedule of the EAS", TS 23.558
/// Table 8.5.3.2-2). An EAS with no schedule is always available. The
/// schedule repeats weekly, so a window longer than a week is checked over
/// its first week.
pub(crate) fn schedule_covers(
    scheds: Option<&[ScheduledCommunicationTime]>,
    window: &TimeWindow,
) -> bool {
    const DAY: i64 = 86_400;
    let Some(scheds) = scheds.filter(|s| !s.is_empty()) else {
        return true;
    };
    let (Some(start), Some(stop)) = (
        parse_rfc3339_to_epoch(&window.start_time),
        parse_rfc3339_to_epoch(&window.stop_time),
    ) else {
        return false;
    };
    let stop = stop.min(start + 7 * DAY);
    // Every availability interval that can touch the window.
    let mut avail: Vec<(i64, i64)> = Vec::new();
    for day in (start.div_euclid(DAY) - 1)..=(stop.div_euclid(DAY) + 1) {
        // 1970-01-01 (day 0) was a Thursday; DayOfWeek 1 is Monday.
        let weekday = ((day + 3).rem_euclid(7) + 1) as u8;
        for s in scheds {
            if s.days_of_week
                .as_ref()
                .is_some_and(|d| !d.contains(&weekday))
            {
                continue;
            }
            let from = s
                .time_of_day_start
                .as_deref()
                .map_or(Some(0), parse_time_of_day);
            let to = s
                .time_of_day_end
                .as_deref()
                .map_or(Some(DAY), parse_time_of_day);
            let (Some(from), Some(mut to)) = (from, to) else {
                continue;
            };
            if to <= from {
                to += DAY; // the slot runs past midnight
            }
            avail.push((day * DAY + from, day * DAY + to));
        }
    }
    avail.sort_unstable();
    // Extend the covered span from the window's start until a gap.
    let mut covered = start;
    for (a, b) in avail {
        if a > covered {
            break;
        }
        covered = covered.max(b);
    }
    if start == stop {
        covered > start
    } else {
        covered >= stop
    }
}

/// Overlap test for two `ServiceArea`s: a shared cell (ECGI/NCGI) or TAI, or
/// a shared geographic area or civic address.
pub fn service_area_overlap(a: &ServiceArea, b: &ServiceArea) -> bool {
    let top = match (&a.top_serv_ar, &b.top_serv_ar) {
        (Some(x), Some(y)) => {
            lists_overlap(&x.tais, &y.tais)
                || lists_overlap(&x.ncgis, &y.ncgis)
                || lists_overlap(&x.ecgis, &y.ecgis)
        }
        _ => false,
    };
    let geo = match (&a.geo_serv_ar, &b.geo_serv_ar) {
        (Some(x), Some(y)) => {
            lists_overlap(&x.geo_ars, &y.geo_ars) || lists_overlap(&x.civic_addrs, &y.civic_addrs)
        }
        _ => false,
    };
    top || geo
}

/// TS 24.558 `EasDiscoveryResp` — body of a successful `GetEASDiscInfo`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoveryResp {
    /// Discovered EAS entries (1..N: when nothing matches there is no body at
    /// all, the EES answers 204, #2324). Left out only by the nextgsim#472
    /// demo's not-ready answer, which carries `easInstInfos` alone: TS 24.558
    /// §5.3.2.2.2 describes that answer as one where "an EAS profile is not
    /// provided" (`24558-j50.txt:1666-1670`), an interpretation of a member the
    /// type marks M. Every other answer is non-empty, so its body is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_eas: Vec<DiscoveredEas>,
    /// `easInstInfos` (EdgeApp_2, `map(EASInstantiationInfo)`, minProperties
    /// 1): written only by the nextgsim#472 demo; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eas_inst_infos: Option<std::collections::BTreeMap<String, EasInstantiationInfo>>,
    /// Negotiated supported features (echoed, eesd-11).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
}

/// TS 29.558 `EASInstantiationInfo`
/// (`TS29558_Eecs_EESRegistration.yaml:458-471`): `easId` and `status` (M);
/// `instCrit` (O) is not modelled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EasInstantiationInfo {
    pub eas_id: String,
    /// `InstantiationStatus` (`:584-599`): `INSTANTIATED` or `INSTANTIABLE`,
    /// an open enumeration, so any string is accepted on the wire.
    pub status: String,
}

/// `InstantiationStatus` `INSTANTIATED`.
pub const INSTANTIATED: &str = "INSTANTIATED";
/// `InstantiationStatus` `INSTANTIABLE`: instantiable but not yet instantiated.
pub const INSTANTIABLE: &str = "INSTANTIABLE";

/// TS 24.558 `DiscoveredEAS` — one discovered EAS (full `EASProfile`, no
/// invented scoring).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredEas {
    pub eas: EasProfile,
    /// A TS 29.500 §6.6.3 vendor-specific member, written only by the
    /// nextgsim#471 demo (`achievableLatency`, `budgetSrc`); absent otherwise,
    /// so the body is what it was.
    #[serde(
        rename = "vendorSpecific-032473",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vendor_specific: Option<serde_json::Value>,
}

impl DiscoveredEas {
    /// The `DiscoveredEas` of `eas`, with no vendor-specific member.
    pub fn of(eas: EasProfile) -> Self {
        Self {
            eas,
            vendor_specific: None,
        }
    }
}

/// TS 24.558 `EASDiscEventIDs` value: an EAS selected by the subscription's
/// `easDiscoveryFilter` became available or unavailable
/// (`TS24558_Eees_EASDiscovery.yaml:664-679`).
pub const EAS_AVAILABILITY_CHANGE: &str = "EAS_AVAILABILITY_CHANGE";
/// TS 24.558 `EASDiscEventIDs` value: a member of a monitored EAS's profile
/// that the subscription's `easDynInfoFilter` flags changed
/// (`TS24558_Eees_EASDiscovery.yaml:664-679`).
pub const EAS_DYNAMIC_INFO_CHANGE: &str = "EAS_DYNAMIC_INFO_CHANGE";

/// #2317: whether `event` is an `EASDiscEventIDs` value this EES can notify.
///
/// The type is an open enumeration, but its catch-all string "is not used to
/// encode content defined in the present version of this API": a
/// subscription to any other value could never be notified, so it is refused
/// rather than stored as a subscription that silently never fires.
pub fn is_known_disc_event(event: &str) -> bool {
    event == EAS_AVAILABILITY_CHANGE || event == EAS_DYNAMIC_INFO_CHANGE
}

/// #2317: a change to the registered EAS set — the triggers of TS 23.558
/// §8.5.2.3.3 step 1 that this EES observes.
#[derive(Debug, Clone, Copy)]
pub enum EasChange<'a> {
    /// A new EAS registration.
    Registered(&'a EasProfile),
    /// An EAS registration replaced (PUT) or merge-patched (PATCH).
    Updated {
        old: &'a EasProfile,
        new: &'a EasProfile,
    },
    /// An EAS registration deleted or expired.
    Removed(&'a EasProfile),
}

/// TS 24.558 `EasDynamicInfoFilter` (Table 6.3.5.2.9-1,
/// `TS24558_Eees_EASDiscovery.yaml:603-613`). `dynInfoFilter` is mandatory,
/// `minItems: 1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasDynamicInfoFilter {
    pub dyn_info_filter: Vec<EasDynamicInfoFilterData>,
}

/// TS 24.558 `EasDynamicInfoFilterData` (Table 6.3.5.2.10-1,
/// `TS24558_Eees_EASDiscovery.yaml:615-654`): the EAS to monitor and a flag
/// per member whose change the EEC wants notified. Every flag defaults to
/// `false` when omitted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasDynamicInfoFilterData {
    /// The application identifier of the monitored EAS. Named `eecId` on the
    /// wire: the table NOTE keeps the OpenAPI name for backward compatibility
    /// "although it indicates the application identifier of the EAS".
    pub eec_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_status: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_ac_ids: Option<bool>,
    /// EAS description. No `EASProfile` member carries a description
    /// (`TS29558_Eees_EASRegistration.yaml` EASProfile), so a change to it
    /// cannot be observed and this flag never fires on its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_desc: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_pt: Option<bool>,
    /// Restricts monitoring to the EAS reachable at this endpoint (TS 23.558
    /// Table 8.5.3.4-2: "If no EAS endpoint is provided, all EASs registered in
    /// the EES will be monitored").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_end_point: Option<EndPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_feature: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_schedule: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_area: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_kpi: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svc_cont: Option<bool>,
}

impl EasDynamicInfoFilterData {
    /// Whether this entry monitors the EAS whose profile is `eas`.
    fn monitors(&self, eas: &EasProfile) -> bool {
        self.eec_id == eas.eas_id
            && self
                .eas_end_point
                .as_ref()
                .is_none_or(|ep| ep.shares_address(&eas.end_pt))
    }

    /// Whether a flagged member differs between `old` and `new`.
    fn flagged_change(&self, old: &EasProfile, new: &EasProfile) -> bool {
        let on = |f: Option<bool>| f.unwrap_or(false);
        (on(self.eas_status) && old.status_differs(new))
            || (on(self.eas_ac_ids) && old.ac_ids != new.ac_ids)
            || (on(self.eas_pt) && old.end_pt != new.end_pt)
            || (on(self.eas_feature) && old.eas_feats != new.eas_feats)
            || (on(self.eas_schedule) && old.scheds != new.scheds)
            || (on(self.svc_area) && old.svc_area != new.svc_area)
            || (on(self.svc_kpi) && old.svc_kpi != new.svc_kpi)
            || (on(self.svc_cont)
                && (old.svc_cont_supp != new.svc_cont_supp
                    || old.svc_cont_supp_ext1 != new.svc_cont_supp_ext1
                    || old.trans_cont_supp != new.trans_cont_supp))
    }
}

/// TS 24.558 `EasDiscoveryNotification`
/// (`TS24558_Eees_EASDiscovery.yaml:475-513`) — the callback body the EES POSTs
/// to a discovery subscription's `notificationUri` when a matching EAS changes.
///
/// Required IEs (yaml:510-513): `subId`, `eventType`, `discoveredEas`
/// (minItems 1). Of the optional maps, `edgeLoadAnalytics` is never emitted,
/// and `easInstInfos` only by the nextgsim#472 demo (d443b-eas-lifecycle,
/// mode `lifecycle-sub`) to the subscription whose `easIntTrigSup` triggered
/// the EAS: every other notification is written as before, without it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoveryNotification {
    /// Identifier of the individual discovery subscription — the server-minted
    /// `subscriptionId` (yaml:479-483; REQUIRED).
    pub sub_id: String,
    /// The discovery event being reported (`EASDiscEventIDs`, yaml:484-485;
    /// REQUIRED, open-enum string).
    pub event_type: String,
    /// The discovered EAS entries (`DiscoveredEas`, yaml:486-491, minItems 1;
    /// REQUIRED).
    pub discovered_eas: Vec<DiscoveredEas>,
    /// `easInstInfos` (yaml:492-499, `minProperties: 1`): the instantiation
    /// status of each EAS in `discoveredEas`, keyed by `easId`. Written only
    /// when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eas_inst_infos: Option<std::collections::BTreeMap<String, EasInstantiationInfo>>,
}

/// TS 24.558 `EASDiscoverySubscription` (subset) — discovery-change
/// subscription resource. `notificationUri` is mandatory; `subscriptionId`
/// and `expTime` are server-managed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoverySubscription {
    /// `eecId` — **mandatory** (`TS24558_Eees_EASDiscovery.yaml:471-473`).
    ///
    /// #105: the required set is `eecId` + `easEventType`. This struct made
    /// `notificationUri` mandatory instead and carried neither, so a conformant
    /// subscription body was rejected while a non-conformant one was required.
    #[serde(default)]
    pub eec_id: String,
    /// `easEventType` — **mandatory** (yaml:471-473).
    #[serde(default)]
    pub eas_event_type: String,
    /// `notificationDestination` — **optional** (yaml:445), and differently named
    /// from the `notificationUri` this used to require. `notificationUri` is still
    /// accepted as an alias so the matched-simulator body keeps working.
    #[serde(
        default,
        alias = "notificationUri",
        skip_serializing_if = "Option::is_none"
    )]
    pub notification_destination: Option<String>,
    /// `easDynInfoFilter` (optional) — dropped before #105, then stored as
    /// passthrough JSON that nothing read (#2317). It selects what an
    /// `EAS_DYNAMIC_INFO_CHANGE` subscription is notified about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_dyn_info_filter: Option<EasDynamicInfoFilter>,
    /// `easSvcContinuity` — an array of `ACRScenario` (yaml:432-437). #2317:
    /// it was a `bool`, so a conformant body carrying the array was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_svc_continuity: Option<Vec<String>>,
    /// `ueId` (optional GPSI, yaml:424-425) — dropped before #2317.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_id: Option<String>,
    /// `websockNotifConfig` (optional, passthrough) — dropped before #105.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub websock_notif_config: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requestor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_discovery_filter: Option<EasDiscoveryFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_time: Option<String>,
    /// Server-minted resource identifier (read-only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    /// `easIntTrigSup` (EdgeApp_2, `TS24558_Eees_EASDiscovery.yaml:456-462`):
    /// whether the EES should trigger the instantiation of the requested EAS
    /// (TS 24.558 §5.3.2.3.2 d) 1)). Read on Subscribe by the nextgsim#472
    /// demo (d443b-eas-lifecycle, mode `lifecycle-sub`) and **never written**,
    /// so a 201, GET or PUT body is the same with or without it.
    #[serde(default, skip_serializing)]
    pub eas_int_trig_sup: Option<bool>,
}

/// TS 24.558 `EasDiscoverySubscriptionPatch` (yaml:210-238). Every member is
/// optional; an absent one leaves the stored value alone (#105).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EasDiscoverySubscriptionPatch {
    #[serde(
        default,
        alias = "notificationUri",
        skip_serializing_if = "Option::is_none"
    )]
    pub notification_destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_discovery_filter: Option<EasDiscoveryFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_dyn_info_filter: Option<EasDynamicInfoFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_svc_continuity: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_time: Option<String>,
}

impl EasDiscoverySubscription {
    /// Apply a partial update in place (#105). Absent members are left alone --
    /// that is what makes this a PATCH rather than a PUT.
    pub fn apply_patch(&mut self, patch: &EasDiscoverySubscriptionPatch) {
        if let Some(v) = &patch.notification_destination {
            self.notification_destination = Some(v.clone());
        }
        if let Some(v) = &patch.eas_discovery_filter {
            self.eas_discovery_filter = Some(v.clone());
        }
        if let Some(v) = &patch.eas_event_type {
            self.eas_event_type = v.clone();
        }
        if let Some(v) = &patch.eas_dyn_info_filter {
            self.eas_dyn_info_filter = Some(v.clone());
        }
        if let Some(v) = &patch.eas_svc_continuity {
            self.eas_svc_continuity = Some(v.clone());
        }
        if let Some(v) = &patch.exp_time {
            self.exp_time = Some(v.clone());
        }
    }

    /// True when this subscription's filter would select `eas`.
    pub fn filter_matches(&self, eas: &EasProfile) -> bool {
        self.eas_discovery_filter
            .as_ref()
            .is_none_or(|f| f.matches(eas))
    }

    /// #2317: the subscription members the stored resource must satisfy
    /// beyond what serde enforces — `eecId` and `easEventType` non-empty
    /// (yaml:471-473), `easEventType` one this EES can notify, and a
    /// `dynInfoFilter` with at least one entry, each naming its EAS
    /// (`minItems: 1`, `required: [eecId]`). `Err` is the 400 `(cause,
    /// detail)`.
    pub fn validate(&self) -> Result<(), (&'static str, String)> {
        let missing = |d: &str| Err((cause::MANDATORY_IE_MISSING, d.to_string()));
        if self.eec_id.trim().is_empty() {
            return missing("Mandatory IE eecId is missing or empty");
        }
        if self.eas_event_type.trim().is_empty() {
            return missing("Mandatory IE easEventType is missing or empty");
        }
        if !is_known_disc_event(&self.eas_event_type) {
            return Err((
                cause::MANDATORY_IE_INCORRECT,
                format!(
                    "easEventType {} is not an EASDiscEventIDs value this EES notifies \
                     ({EAS_AVAILABILITY_CHANGE} or {EAS_DYNAMIC_INFO_CHANGE})",
                    self.eas_event_type
                ),
            ));
        }
        if let Some(f) = &self.eas_discovery_filter {
            f.validate()?;
        }
        if let Some(f) = &self.eas_dyn_info_filter {
            if f.dyn_info_filter.is_empty() {
                return missing("easDynInfoFilter.dynInfoFilter is empty (minItems 1)");
            }
            if f.dyn_info_filter.iter().any(|d| d.eec_id.trim().is_empty()) {
                return missing("easDynInfoFilter.dynInfoFilter[].eecId is empty");
            }
        }
        Ok(())
    }

    /// #2317: the profile to report to this subscription for `change`, or
    /// `None` when the change is not an event it subscribed to. The event
    /// type decides (TS 23.558 Table 8.5.3.4-1: the discovery filters apply to
    /// "EAS availability change", the dynamic information filters to "EAS
    /// dynamic information change").
    ///
    /// `EAS_AVAILABILITY_CHANGE` — an EAS within the `easDiscoveryFilter`
    /// becomes available or unavailable:
    /// - a registration the filter selects;
    /// - a removal (deregistration, expiry) of an EAS the filter selected,
    ///   reported [`as_disabled`](EasProfile::as_disabled);
    /// - an update that moves the EAS into the filter (the new profile), or
    ///   out of it (the new profile [`as_disabled`](EasProfile::as_disabled):
    ///   unavailable to this subscriber, reported as a removal is, the same
    ///   interpretation), or changes the status of an EAS the filter selects
    ///   before and after.
    ///
    /// `EAS_DYNAMIC_INFO_CHANGE` — a monitored EAS changes a member a
    /// `dynInfoFilter` entry flags. Registration and removal of a monitored
    /// EAS count as a status change (an interpretation: the EAS goes from
    /// absent to enabled, or to disabled), so they reach an entry that sets
    /// `easStatus`. With no `easDynInfoFilter` every registered EAS is
    /// monitored for every flag, as Table 8.5.3.4-2 has it for an absent
    /// endpoint.
    ///
    /// The UE is `at` this position: for an EAS whose service area it is outside
    /// ([`UePosition::is_outside`]), nothing is notified (TS 24.558 §5.3.2.4.2). An area that
    /// moves away from the UE, or to it, is an EAS that goes or comes. The default position
    /// leaves out nothing.
    pub fn notification_profile(
        &self,
        change: &EasChange<'_>,
        at: &UePosition,
    ) -> Option<EasProfile> {
        let serves = |p: &EasProfile| !at.is_outside(p.svc_area.as_ref());
        match self.eas_event_type.as_str() {
            EAS_AVAILABILITY_CHANGE => {
                let selects = |p: &EasProfile| serves(p) && self.filter_matches(p);
                match *change {
                    EasChange::Registered(p) => selects(p).then(|| p.clone()),
                    EasChange::Removed(p) => selects(p).then(|| p.as_disabled()),
                    EasChange::Updated { old, new } => match (selects(old), selects(new)) {
                        (false, true) => Some(new.clone()),
                        (true, false) => Some(new.as_disabled()),
                        (true, true) if old.status_differs(new) => Some(new.clone()),
                        _ => None,
                    },
                }
            }
            EAS_DYNAMIC_INFO_CHANGE => {
                let status = |d: &EasDynamicInfoFilterData| d.eas_status.unwrap_or(false);
                match *change {
                    EasChange::Registered(p) => {
                        (serves(p) && self.monitored(p, status)).then(|| p.clone())
                    }
                    EasChange::Removed(p) => {
                        (serves(p) && self.monitored(p, status)).then(|| p.as_disabled())
                    }
                    EasChange::Updated { old, new } => {
                        let (was, is) = (serves(old), serves(new));
                        let flagged = |d: &EasDynamicInfoFilterData| {
                            d.flagged_change(old, new) || (was != is && status(d))
                        };
                        if !(was || is)
                            || !(self.monitored(old, flagged) || self.monitored(new, flagged))
                        {
                            return None;
                        }
                        Some(if is { new.clone() } else { new.as_disabled() })
                    }
                }
            }
            _ => None,
        }
    }

    /// Whether an entry of `easDynInfoFilter` that is `wanted` monitors the EAS. Without the
    /// filter every EAS is monitored for every flag.
    fn monitored(
        &self,
        eas: &EasProfile,
        wanted: impl Fn(&EasDynamicInfoFilterData) -> bool,
    ) -> bool {
        let Some(filter) = &self.eas_dyn_info_filter else {
            return wanted(&EasDynamicInfoFilterData {
                eas_status: Some(true),
                eas_ac_ids: Some(true),
                eas_pt: Some(true),
                eas_feature: Some(true),
                eas_schedule: Some(true),
                svc_area: Some(true),
                svc_kpi: Some(true),
                svc_cont: Some(true),
                ..Default::default()
            });
        };
        let mut entries = filter.dyn_info_filter.iter();
        entries.any(|d| d.monitors(eas) && wanted(d))
    }

    /// Whether the subscription is about an EAS that is updated from `old` to `new`, whatever
    /// changes.
    pub fn concerns(&self, old: &EasProfile, new: &EasProfile) -> bool {
        [old, new]
            .into_iter()
            .any(|p| match self.eas_event_type.as_str() {
                EAS_DYNAMIC_INFO_CHANGE => self.monitored(p, |_| true),
                _ => self.filter_matches(p),
            })
    }
}

// ---------------------------------------------------------------------------
// eesd-11: SupportedFeatures negotiation + valid 3GPP ProblemDetails causes.
// ---------------------------------------------------------------------------

/// Feature bitmask the EES supports (TS 29.558 §7.8). Bit 0 is reserved here as
/// a representative negotiable feature so the negotiation path is exercised; no
/// optional *behaviour* is gated on it yet.
pub const EES_SUPPORTED_FEATURES: u64 = 0x1;

/// Negotiate the `suppFeat` to echo: the hex AND of the consumer's requested
/// mask and [`EES_SUPPORTED_FEATURES`]. Returns `None` when the consumer sent
/// no (or an unparseable) `suppFeat`, so it is omitted from the response.
pub fn negotiate_supp_feat(requested: Option<&str>) -> Option<String> {
    negotiate_supp_feat_with(requested, EES_SUPPORTED_FEATURES)
}

/// [`negotiate_supp_feat`] against `supported` instead of
/// [`EES_SUPPORTED_FEATURES`]: the nextgsim#472 demo's discovery adds
/// EdgeApp_2.
pub fn negotiate_supp_feat_with(requested: Option<&str>, supported: u64) -> Option<String> {
    let req = requested?.trim();
    if req.is_empty() {
        return None;
    }
    let req_bits = u64::from_str_radix(req, 16).ok()?;
    Some(format!("{:x}", req_bits & supported))
}

/// Eees_EASDiscovery feature 4, EdgeApp_2 (TS 24.558 Table 6.3.7-1,
/// `24558-k00.txt:5574-5600`): bit 3 of `suppFeat`.
pub const EAS_DISCOVERY_EDGE_APP_2: u64 = 0x8;

/// Valid 3GPP `cause` values (TS 29.500 §5.2.7 / TS 29.571) for ProblemDetails.
pub mod cause {
    pub const MANDATORY_IE_MISSING: &str = "MANDATORY_IE_MISSING";
    /// TS 29.500 Table 5.2.7.2-1: a mandatory IE is present but its value is
    /// not one the receiver can act on.
    pub const MANDATORY_IE_INCORRECT: &str = "MANDATORY_IE_INCORRECT";
    pub const INVALID_MSG_FORMAT: &str = "INVALID_MSG_FORMAT";
    /// TS 29.500 Table 5.2.7.2-1: an optional or conditional IE is present but
    /// its value is incorrect.
    pub const OPTIONAL_IE_INCORRECT: &str = "OPTIONAL_IE_INCORRECT";
    pub const MODIFICATION_NOT_ALLOWED: &str = "MODIFICATION_NOT_ALLOWED";
    pub const SUBSCRIPTION_NOT_FOUND: &str = "SUBSCRIPTION_NOT_FOUND";
    pub const INSUFFICIENT_RESOURCES: &str = "INSUFFICIENT_RESOURCES";
    /// TS 24.558 §5.2.2.2: the cause an EEC registration is refused with when no
    /// matching EAS is identified for even one of its AC profiles.
    pub const RESOURCE_NOT_FOUND: &str = "RESOURCE_NOT_FOUND";
    /// TS 29.558 §8.4.6: the consumer is not registered at the EES.
    pub const REGISTRATION_REQUIRED: &str = "REGISTRATION_REQUIRED";
    /// TS 29.500 §5.2.7.2: the operation is defined by the API but this EES does
    /// not implement it. Used by the #106 capability APIs whose execution needs a
    /// 5GC exposure leg that does not exist in this build — a retry can never
    /// succeed, which is why they are 501 and not 503.
    pub const NOT_IMPLEMENTED: &str = "NOT_IMPLEMENTED";
}

// ---------------------------------------------------------------------------
// eesd-04: RFC 7396 JSON merge-patch (used by PATCH update handlers).
// ---------------------------------------------------------------------------

/// Apply an RFC 7396 (`application/merge-patch+json`) `patch` onto `target`
/// in place. A `null` member removes the key; an object recurses; any other
/// value replaces.
pub fn apply_merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    use serde_json::Value;
    if let Value::Object(patch_map) = patch {
        if !target.is_object() {
            *target = Value::Object(serde_json::Map::new());
        }
        let tmap = target.as_object_mut().expect("target coerced to object");
        for (k, v) in patch_map {
            if v.is_null() {
                tmap.remove(k);
            } else {
                let entry = tmap.entry(k.clone()).or_insert(Value::Null);
                apply_merge_patch(entry, v);
            }
        }
    } else {
        *target = patch.clone();
    }
}

// ---------------------------------------------------------------------------
// eesd-12: expTime (RFC 3339) parsing + epoch helpers for the lifecycle sweep.
// ---------------------------------------------------------------------------

/// Current wall-clock time as Unix epoch seconds.
pub fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Whether `exp_time` (RFC 3339) is at/before `now_epoch`.
///
/// `None` ⇒ never expires (spec-sanctioned, TS 29.558 §8.1.5.2.2). An
/// unparseable timestamp is treated as never-expires (fail-open: do not drop a
/// registration we cannot evaluate).
pub fn is_expired(exp_time: Option<&str>, now_epoch: i64) -> bool {
    match exp_time {
        None => false,
        Some(s) => parse_rfc3339_to_epoch(s).is_some_and(|e| e <= now_epoch),
    }
}

/// Howard Hinnant's `days_from_civil`: days since 1970-01-01 for a proleptic
/// Gregorian (year, month, day).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse an RFC 3339 / ISO 8601 timestamp into Unix epoch seconds. Handles a
/// trailing `Z`, a numeric `±HH:MM`/`±HHMM` offset, and optional fractional
/// seconds (which are truncated). Returns `None` on a malformed input.
pub fn parse_rfc3339_to_epoch(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if s.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(stripped) = rest.strip_prefix('.') {
        let n = stripped.bytes().take_while(u8::is_ascii_digit).count();
        rest = &stripped[n..];
    }
    let offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else {
        let sign = match rest.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let tz = &rest[1..];
        let (h, m) = if let Some((h, m)) = tz.split_once(':') {
            (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
        } else if tz.len() >= 4 {
            (tz.get(0..2)?.parse().ok()?, tz.get(2..4)?.parse().ok()?)
        } else {
            (tz.parse::<i64>().ok()?, 0)
        };
        if !(0..24).contains(&h) || !(0..60).contains(&m) {
            return None;
        }
        sign * (h * 3600 + m * 60)
    };

    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + minute * 60 + second - offset_secs)
}

// The RFC 3339 migration: eesd's `epoch_to_rfc3339(i64)` used to live here. It is
// now `nextgcore_sbi::datetime::epoch_to_rfc3339_signed`, re-exported below under
// the old name so every call site reads unchanged.
//
// This copy was the ONE of the six that was not interchangeable with the others:
// it takes an `i64` and splits it with `div_euclid`/`rem_euclid`, so a pre-epoch
// instant formats correctly instead of wrapping through `u64` into a year around
// 584 billion. That is why the shared module gained a signed entry point rather
// than eesd being narrowed to the `u64` one -- narrowing would have been a silent
// behaviour regression at a wire field, which is exactly what having six copies is
// supposed to stop. The `u64` entry point stays the common case, so no other
// caller changes.
pub use nextgcore_sbi::datetime::epoch_to_rfc3339_signed as epoch_to_rfc3339;

#[cfg(test)]
mod tests {
    use super::*;

    /// The OpenAPI example body (eesd-02 acceptance) round-trips and exposes
    /// the mandatory `easProf.easId` / `easProf.endPt`.
    #[test]
    fn test_eas_registration_deserialize_example() {
        let body =
            r#"{"easProf":{"easId":"eas1.example.com","endPt":{"fqdn":"eas1.example.com"}}}"#;
        let reg: EasRegistration = serde_json::from_str(body).expect("example deserializes");
        assert_eq!(reg.eas_prof.eas_id, "eas1.example.com");
        assert_eq!(
            reg.eas_prof.end_pt.fqdn.as_deref(),
            Some("eas1.example.com")
        );
        assert!(reg.registration_id.is_none());
    }

    /// A body missing the mandatory `endPt` fails to deserialize (mapped to a
    /// 400 MANDATORY_IE_MISSING by the handler).
    #[test]
    fn test_eas_registration_missing_endpt_fails() {
        let body = r#"{"easProf":{"easId":"eas1.example.com"}}"#;
        assert!(serde_json::from_str::<EasRegistration>(body).is_err());
    }

    /// A body missing the mandatory `easProf` fails to deserialize.
    #[test]
    fn test_eas_registration_missing_easprof_fails() {
        let body = r#"{"expTime":"2026-01-01T00:00:00Z"}"#;
        assert!(serde_json::from_str::<EasRegistration>(body).is_err());
    }

    /// Serialization emits the spec camelCase field names (`easId`, `endPt`,
    /// `type`, `svcKpi`, `registrationId`).
    #[test]
    fn test_eas_registration_roundtrip_camelcase() {
        let reg = EasRegistration {
            eas_prof: EasProfile {
                eas_id: "eas1.example.com".into(),
                end_pt: EndPoint {
                    fqdn: Some("eas1.example.com".into()),
                    ..Default::default()
                },
                prov_id: Some("prov-7".into()),
                eas_type: Some("V2X".into()),
                flex_eas_type: None,
                ac_ids: Some(vec!["ac1".into()]),
                svc_area: None,
                svc_kpi: Some(EasServiceKpi {
                    avail: Some(99),
                    ..Default::default()
                }),
                ..Default::default()
            },
            exp_time: None,
            supp_feat: Some("1".into()),
            registration_id: Some("11111111-2222-3333-4444-555555555555".into()),
        };
        let json = serde_json::to_string(&reg).unwrap();
        assert!(json.contains("\"easId\":\"eas1.example.com\""));
        assert!(json.contains("\"endPt\""));
        assert!(json.contains("\"type\":\"V2X\""));
        assert!(json.contains("\"svcKpi\""));
        assert!(json.contains("\"registrationId\""));
        // Round-trips back to an equal value.
        let back: EasRegistration = serde_json::from_str(&json).unwrap();
        assert_eq!(back, reg);
    }

    /// #1540: `EndPoint` serialises only the four TS 29.558 members
    /// (`TS29558_Eees_EASRegistration.yaml:506-530`). A non-conformant sender's
    /// `port` is not an attribute: it is dropped, and the rest still parses.
    #[test]
    fn an_endpoint_has_no_port_member() {
        let ep: EndPoint =
            serde_json::from_str(r#"{"ipv4Addrs":["10.0.0.9"],"port":7814}"#).expect("parses");
        assert_eq!(
            serde_json::to_value(&ep).unwrap(),
            serde_json::json!({ "ipv4Addrs": ["10.0.0.9"] })
        );
        let full = EndPoint {
            uri: Some("http://10.0.0.9:7814".into()),
            fqdn: Some("eas.edge".into()),
            ipv4_addrs: Some(vec!["10.0.0.9".into()]),
            ipv6_addrs: Some(vec!["fd00::9".into()]),
        };
        let mut keys: Vec<String> = serde_json::to_value(&full)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        assert_eq!(keys, ["fqdn", "ipv4Addrs", "ipv6Addrs", "uri"]);
    }

    #[test]
    fn test_endpoint_is_empty() {
        assert!(EndPoint::default().is_empty());
        assert!(!EndPoint {
            fqdn: Some("x".into()),
            ..Default::default()
        }
        .is_empty());
        assert!(EndPoint {
            ipv4_addrs: Some(vec![]),
            ..Default::default()
        }
        .is_empty());
    }

    fn profile(eas_id: &str, eas_type: &str) -> EasProfile {
        EasProfile {
            eas_id: eas_id.into(),
            end_pt: EndPoint {
                fqdn: Some(format!("{eas_id}.edge")),
                ..Default::default()
            },
            prov_id: None,
            eas_type: Some(eas_type.into()),
            flex_eas_type: None,
            ac_ids: Some(vec!["ac1".into(), "ac2".into()]),
            svc_area: None,
            svc_kpi: None,
            ..Default::default()
        }
    }

    /// TS 24.558 Table 6.3.5.2.13-1: exactly one of the three.
    #[test]
    fn a_requestor_id_names_one_requestor_3727() {
        use serde_json::json;
        let read = serde_json::from_value::<RequestorId>;
        for (wire, want) in [
            (
                json!({"eesId": "s-ees"}),
                RequestorId::EesId("s-ees".into()),
            ),
            (
                json!({"easId": "s-eas"}),
                RequestorId::EasId("s-eas".into()),
            ),
            (
                json!({"eecId": "eec-1"}),
                RequestorId::EecId("eec-1".into()),
            ),
            (json!("eec-1"), RequestorId::Plain("eec-1".into())),
        ] {
            let requestor = read(wire.clone()).unwrap();
            assert_eq!(requestor, want);
            assert!(wire.to_string().contains(requestor.id()));
            assert_eq!(serde_json::to_value(requestor).unwrap(), wire);
        }
        // A member that this release does not know is ignored.
        assert!(read(json!({"eecId": "eec-1", "new": 1})).is_ok());
        for wrong in [
            json!({}),
            json!({"eecId": "eec-1", "easId": "s-eas"}),
            json!({"eecId": "eec-1", "eesId": 1}),
            json!({"eecId": 1}),
            json!({"eecId": " "}),
            json!({"id": "eec-1"}),
            json!(["eec-1"]),
            json!(""),
            json!(null),
        ] {
            assert!(read(wrong.clone()).is_err(), "{wrong}");
        }
    }

    /// eesd-05: a `EasDiscoveryReq` deserializes and the filter matches by
    /// easId / stdEasType / acIds.
    #[test]
    fn test_discovery_filter_matches() {
        let body =
            r#"{"requestorId":"eec-1","easDiscoveryFilter":{"easChars":{"stdEasType":"V2X"}}}"#;
        let req: EasDiscoveryReq = serde_json::from_str(body).unwrap();
        assert_eq!(req.requestor_id.id(), "eec-1");
        let filter = req.eas_discovery_filter.unwrap();
        assert!(filter.matches(&profile("eas1", "V2X")));
        assert!(!filter.matches(&profile("eas1", "AR")));

        // #105: AC-side matching moved from the non-spec `EASCharacteristics.acIds`
        // onto the filter's `acChars`, which is the member TS 24.558 defines
        // (yaml:519). Same behaviour, spec-shaped.
        // #2318: in the spec shape, `{acProf: ACProfile}`.
        let ac = |id: &str| AcCharacteristics {
            ac_prof: crate::eec::AcProfile {
                ac_id: id.into(),
                ..Default::default()
            },
        };
        let permitted = EasDiscoveryFilter {
            ac_chars: vec![ac("ac2")],
            ..Default::default()
        };
        assert!(permitted.matches(&profile("eas1", "V2X")));
        let not_permitted = EasDiscoveryFilter {
            ac_chars: vec![ac("acX")],
            ..Default::default()
        };
        assert!(!not_permitted.matches(&profile("eas1", "V2X")));
    }

    /// #2318: `easType` is the flexible type and `stdEasType` the category;
    /// `type` is no `EasCharacteristics` member (the alias that read it into
    /// `easType` is gone). A single object still deserialises into the list.
    #[test]
    fn test_discovery_filter_eas_type_members() {
        let filter: EasDiscoveryFilter =
            serde_json::from_str(r#"{"easChars":{"stdEasType":"V2X"}}"#).unwrap();
        assert_eq!(filter.eas_chars.len(), 1);
        assert_eq!(filter.eas_chars[0].std_eas_type.as_deref(), Some("V2X"));
        let filter: EasDiscoveryFilter =
            serde_json::from_str(r#"{"easChars":{"easType":"robots"}}"#).unwrap();
        assert_eq!(filter.eas_chars[0].eas_type.as_deref(), Some("robots"));
        let flex = EasProfile {
            eas_id: "e".into(),
            flex_eas_type: Some("robots".into()),
            ..Default::default()
        };
        assert!(filter.matches(&flex));
        assert!(
            !filter.matches(&profile("e", "robots")),
            "easType is not the category"
        );
        let filter: EasDiscoveryFilter =
            serde_json::from_str(r#"{"easChars":{"type":"V2X"}}"#).unwrap();
        assert!(
            filter.validate().is_err(),
            "an entry with no member of its own"
        );
    }

    /// #2319 (R1 m6): `shares_address` — the ACR lookup and the
    /// `dynInfoFilter.easEndPoint` narrowing rest on it — matches on an equal
    /// `uri`, an equal `fqdn`, or a shared IPv4 or IPv6 address, and on
    /// nothing else.
    #[test]
    fn shares_address_compares_each_address_form_2319() {
        use serde_json::json;
        let ep = |j: serde_json::Value| -> EndPoint { serde_json::from_value(j).unwrap() };
        let cases = [
            (
                json!({"uri":"https://e:8443/a"}),
                json!({"uri":"https://e:8443/a"}),
                true,
            ),
            (
                json!({"uri":"https://e:8443/a"}),
                json!({"uri":"https://e:8443/b"}),
                false,
            ),
            (
                json!({"fqdn":"e.example"}),
                json!({"fqdn":"e.example","ipv4Addrs":["192.0.2.1"]}),
                true,
            ),
            (
                json!({"ipv4Addrs":["192.0.2.1","192.0.2.2"]}),
                json!({"ipv4Addrs":["192.0.2.2"]}),
                true,
            ),
            (
                json!({"ipv4Addrs":["192.0.2.1"]}),
                json!({"ipv4Addrs":["192.0.2.3"]}),
                false,
            ),
            (
                json!({"ipv6Addrs":["2001:db8::1"]}),
                json!({"ipv6Addrs":["2001:db8::9","2001:db8::1"]}),
                true,
            ),
            (
                json!({"ipv6Addrs":["2001:db8::1"]}),
                json!({"ipv4Addrs":["192.0.2.1"]}),
                false,
            ),
            (
                json!({"fqdn":"e.example"}),
                json!({"uri":"https://e.example"}),
                false,
            ),
            (json!({}), json!({}), false),
        ];
        for (a, b, want) in cases {
            let (a, b) = (ep(a), ep(b));
            assert_eq!(a.shares_address(&b), want, "{a:?} / {b:?}");
            assert_eq!(b.shares_address(&a), want, "symmetric: {b:?} / {a:?}");
        }
    }

    /// eesd-05: service-area overlap (shared TAI) gates discovery.
    #[test]
    fn test_service_area_overlap() {
        let area = |tac: &str| -> ServiceArea {
            serde_json::from_value(serde_json::json!({"topServAr":{"tais":[{"tac":tac}]}})).unwrap()
        };
        let (a, b, c) = (area("000001"), area("000001"), area("000002"));
        assert!(service_area_overlap(&a, &b));
        assert!(!service_area_overlap(&a, &c));
    }

    /// eesd-11: suppFeat is the hex intersection of requested & EES-supported.
    #[test]
    fn test_negotiate_supp_feat() {
        assert_eq!(negotiate_supp_feat(Some("1")).as_deref(), Some("1"));
        // requested bit 1 not supported → masked out.
        assert_eq!(negotiate_supp_feat(Some("3")).as_deref(), Some("1"));
        assert_eq!(negotiate_supp_feat(Some("2")).as_deref(), Some("0"));
        assert_eq!(negotiate_supp_feat(None), None);
        assert_eq!(negotiate_supp_feat(Some("")), None);
    }

    /// eesd-04: RFC 7396 merge-patch replaces, recurses, and removes (null).
    #[test]
    fn test_apply_merge_patch() {
        let mut target = serde_json::json!({
            "easProf": {"easId": "eas1", "type": "V2X", "provId": "p1"},
            "expTime": "2026-01-01T00:00:00Z"
        });
        let patch = serde_json::json!({
            "easProf": {"type": "AR", "provId": null},
            "expTime": "2027-01-01T00:00:00Z"
        });
        apply_merge_patch(&mut target, &patch);
        assert_eq!(target["easProf"]["type"], "AR");
        assert_eq!(target["easProf"]["easId"], "eas1"); // untouched
        assert!(target["easProf"].get("provId").is_none()); // removed by null
        assert_eq!(target["expTime"], "2027-01-01T00:00:00Z");
    }

    /// eesd-12: RFC 3339 parsing round-trips and `is_expired` honours
    /// absent = never-expires.
    #[test]
    fn test_exp_time_parse_and_expiry() {
        for bad in [
            "2030-13-01T00:00:00Z",
            "2030-01-01T24:00:00Z",
            "2030-01-01T00:00:00+9223372036854775807:00",
            "2030-01-01T00:00:00+-1:00",
            "tomorrow, at about noon",
        ] {
            assert_eq!(parse_rfc3339_to_epoch(bad), None, "{bad}");
        }
        let e = parse_rfc3339_to_epoch("1970-01-01T00:00:00Z").unwrap();
        assert_eq!(e, 0);
        let e2 = parse_rfc3339_to_epoch("2000-01-01T00:00:00Z").unwrap();
        assert_eq!(e2, 946_684_800);
        // Offset handling: +01:00 is one hour earlier in UTC.
        assert_eq!(
            parse_rfc3339_to_epoch("2000-01-01T01:00:00+01:00").unwrap(),
            946_684_800
        );
        // Fractional seconds are tolerated.
        assert_eq!(
            parse_rfc3339_to_epoch("2000-01-01T00:00:00.500Z").unwrap(),
            946_684_800
        );
        assert!(parse_rfc3339_to_epoch("not-a-date").is_none());

        assert!(is_expired(Some("2000-01-01T00:00:00Z"), 946_684_801));
        assert!(!is_expired(Some("2000-01-01T00:00:00Z"), 946_684_799));
        assert!(!is_expired(None, 946_684_800)); // never expires
        assert!(!is_expired(Some("garbage"), i64::MAX)); // fail-open
    }

    /// eesd-12: epoch ↔ RFC 3339 round-trips for a representative instant.
    #[test]
    fn test_epoch_to_rfc3339_roundtrip() {
        let s = epoch_to_rfc3339(946_684_800);
        assert_eq!(s, "2000-01-01T00:00:00Z");
        let back = parse_rfc3339_to_epoch(&s).unwrap();
        assert_eq!(back, 946_684_800);
    }

    /// #1388: an EASServiceKPI written with the schema's own keys
    /// (`TS29558_Eees_EASRegistration.yaml` l.429-448, hand-typed here, not built
    /// from our structs) populates every member, and serialises back under the
    /// same keys, never the old `availability` / `avlStor` / `conBdwth`.
    #[test]
    fn eas_service_kpi_round_trips_the_spec_keys() {
        let wire = r#"{"maxReqRate":10,"maxRespTime":20,"avail":99,"avlComp":4,
            "avlGraComp":2,"avlMem":512,"avlStrg":1024,"connBand":"100 Mbps"}"#;
        let kpi: EasServiceKpi = serde_json::from_str(wire).unwrap();
        assert_eq!(kpi.avail, Some(99));
        assert_eq!(kpi.avl_strg, Some(1024));
        assert_eq!(kpi.conn_band.as_deref(), Some("100 Mbps"));
        assert_eq!(kpi.max_req_rate, Some(10));
        assert_eq!(kpi.avl_mem, Some(512));

        let back = serde_json::to_value(&kpi).unwrap();
        let want: serde_json::Value = serde_json::from_str(wire).unwrap();
        assert_eq!(back, want, "serialises under exactly the spec keys");
        for old in ["availability", "avlStor", "conBdwth"] {
            assert!(back.get(old).is_none(), "{old} is not an EASServiceKPI key");
        }
    }
}
