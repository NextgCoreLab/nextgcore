//! UDM interaction: `Nudm_UECM_Registration` and `Nudm_SDM_Get sm-data` (#79).
//!
//! TS 23.502 §4.3.2.2.1 step 4: during UE-requested PDU Session Establishment the
//! SMF **registers itself with the UDM** as the serving SMF for the SUPI/PDU
//! session (`Nudm_UECM_Registration`, TS 29.503 §5.3.2) and **retrieves the SM
//! subscription data** (`Nudm_SDM_Get sm-data`, §5.2.2.2), then enforces what it
//! retrieved.
//!
//! # What was missing, precisely
//!
//! #204 gave this daemon a UDM *discovery* routine and one real SDM call — for
//! `smf-select-data`, to learn the subscribed default DNN when the AMF supplies
//! none. That is the whole of the SMF's UDM interaction before #79:
//!
//! - **No UECM registration at all.** `rg smf-registrations` across `src/`
//!   returned nothing, so the UDM held no serving-SMF record and any procedure
//!   that resolves the serving SMF through the UDM had nothing to resolve.
//! - **No `sm-data` retrieval**, so the subscribed session-AMBR and default 5QI
//!   were never consulted. QoS came from the AMF's request body and
//!   `default_flow::local_decision` — a *local config* default.
//!   Behind a real UDM that means the SMF applies the operator's file instead of
//!   the subscriber's profile.
//!
//! # The subscription is a baseline, and the PCF still outranks it
//!
//! TS 29.512 §4.2.2.5 / §4.2.2.6: the SMF provides the subscribed Session-AMBR and
//! default QoS, and the PCF authorises them "based on the operator's policy"; TS
//! 23.501 §5.7.2.7: the SMF changes the subscribed Session-AMBR "based on
//! interaction with the PCF". So the precedence here is
//! `PCF` then `subscription` then `config default`, and the subscription is
//! consulted only to build the input the PCF's decision replaces — or, with no PCF
//! configured, to be the answer.
//! Getting this order wrong in the other direction would have a subscription
//! override a policy decision, which is a conformance defect rather than a
//! degradation.
//!
//! # Off by default
//!
//! Gated on `SMF_UDM=1`. A runtime switch for the recorded reason (a
//! cargo-feature-gated path is left uncompiled by CI and rots), and off by default
//! because #79 says so explicitly: the E2E harness has no conformant UDM, and
//! enforcing subscription data that no UDM supplies would regress the matched-sim
//! data-plane path that CI does gate on.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::session_types::Allowed;
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::error::SbiResult;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// Is the UDM leg enabled for this process?
static UDM_ENABLED: AtomicBool = AtomicBool::new(false);

/// This SMF's NF instance id, as the NRF knows it.
///
/// Seeded from the value NRF registration used, so the `smfInstanceId` the UDM
/// records is the one a peer resolving this SMF through the NRF would dial. A
/// second, independently minted uuid would make the UDM's serving-SMF record point
/// at an instance nothing else in the deployment knows.
static SMF_INSTANCE_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Enable the UDM leg (called once at startup).
pub fn enable() {
    UDM_ENABLED.store(true, Ordering::SeqCst);
    log::info!(
        "[SMF] UDM interaction ENABLED: sessions will register with the UDM and \
         enforce subscribed SM data (TS 23.502 §4.3.2.2.1)"
    );
}

pub fn enabled() -> bool {
    UDM_ENABLED.load(Ordering::SeqCst)
}

/// Record the NF instance id NRF registration used.
pub fn set_instance_id(id: &str) {
    if !id.is_empty() {
        let _ = SMF_INSTANCE_ID.set(id.to_string());
    }
}

/// This SMF's instance id. Falls back to the shared resolver when NRF
/// registration never happened, so a UECM registration still carries the
/// `smfInstanceId` its schema requires rather than an empty string.
///
/// Issue #187: the fallback resolves through
/// [`nextgcore_sbi::nf_instance_id`] instead of minting its own UUID. The
/// comment above says a second, independently minted uuid would point the UDM's
/// serving-SMF record at an instance nothing else knows — and that is exactly
/// what this line did whenever registration had not happened yet.
pub fn smf_instance_id() -> &'static str {
    SMF_INSTANCE_ID.get_or_init(|| {
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Smf).to_string()
    })
}

/// Test-only: set the switch without going through startup.
///
/// The caller must hold [`crate::context::PROCESS_STATE_TEST_LOCK`]: this switch is
/// one of the four ambient globals that lock covers, and #308 showed that guarding
/// the writers while leaving the readers free is not weaker protection but none.
#[cfg(test)]
pub fn set_for_test(on: bool) {
    UDM_ENABLED.store(on, Ordering::SeqCst);
}

/// The subscribed values this SMF acts on, from `SessionManagementSubscriptionData`.
///
/// A narrow struct rather than the whole schema: these are the members #79 names as
/// enforceable (`sessionAmbr`, `5gQosProfile.5qi`), plus the ARP that comes with the
/// QoS profile because TS 29.571 makes it `required` there and it is what an EPS
/// bearer's ARP is derived from (#117). Everything else in `DnnConfiguration` is
/// deliberately not modelled — a member parsed and never enforced reads as
/// implemented and is not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribedSmData {
    /// The groups the UE is in (`internalGroupIds`, #3211).
    pub group_ids: Vec<String>,
    /// Subscribed session-AMBR uplink, in bits per second.
    pub sess_ambr_ul_bps: Option<u64>,
    /// Subscribed session-AMBR downlink, in bits per second.
    pub sess_ambr_dl_bps: Option<u64>,
    /// Subscribed default 5QI.
    pub default_5qi: Option<u8>,
    /// ARP priority level from the subscribed default QoS profile.
    pub arp_priority_level: Option<u8>,
    /// The whole default QoS profile, for the PCF (#2723).
    pub default_qos: Option<SubscribedDefaultQos>,
    /// The PDU session types of the subscription, its default first; empty when it
    /// states none.
    pub pdu_session_types: Vec<String>,
    /// The default SSC mode, 1 to 3.
    pub default_ssc_mode: Option<u8>,
    /// The SSC modes of the subscription, the default included: bit 0 is mode 1. 0 when
    /// it states none.
    pub ssc_modes: u8,
    /// The User Plane Security Policy (#2666).
    pub up_security: Option<crate::up_security::UpSecurity>,
    /// The limits of an Ethernet session (#3509); `None` when they cannot be kept.
    pub ethernet: Option<crate::ethernet::Subscribed>,
    /// The address that the UE always gets (#2732).
    pub static_address: crate::static_address::StaticAddress,
    /// The networks behind the UE (#3563).
    pub framed_routes: crate::framed_routes::FramedRoutes,
    pub unusable_routes: crate::framed_routes::Unusable,
    /// `secondaryAuth`: a DN-AAA server has to authenticate the UE (#2670).
    pub secondary_auth: bool,
    /// Not of the subscription: the DN authorization profile index of a DN-AAA server (#3682).
    pub auth_profile: Option<String>,
}

/// `SubscribedDefaultQos` (TS 29.571 §5.5.4.2), read from the subscription and sent to the
/// PCF as `subsDefQos` (TS 29.512 §4.2.2.6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribedDefaultQos {
    #[serde(rename = "5qi")]
    pub five_qi: u8,
    pub arp: crate::policy::Arp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_level: Option<u8>,
}

impl SubscribedDefaultQos {
    fn parse(qos: &serde_json::Value) -> Option<Self> {
        let parsed: Self = serde::Deserialize::deserialize(qos).ok()?;
        let arp = (1..=15).contains(&parsed.arp.priority_level);
        let level = parsed.priority_level.is_none_or(|p| (1..=127).contains(&p));
        (arp && level).then_some(parsed)
    }
}

/// The subscribed values that the PCF of a session was told last (#2723). A change of the
/// subscription is one of these, not a difference to what the PCF authorised.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ToldPcf {
    /// Uplink and downlink, in bits per second.
    pub sess_ambr: Option<(u64, u64)>,
    pub default_qos: Option<SubscribedDefaultQos>,
}

impl SubscribedSmData {
    /// What of this goes to the PCF.
    pub fn for_pcf(&self) -> ToldPcf {
        ToldPcf {
            sess_ambr: self.sess_ambr_ul_bps.zip(self.sess_ambr_dl_bps),
            default_qos: self.default_qos.clone(),
        }
    }

    /// The types that the session may have (#2731): those subscribed, of what this SMF has for
    /// it (`configured`). `Err` when the UE asks for another one.
    pub fn allowed_types(
        &self,
        configured: Allowed,
        requested: Option<u8>,
    ) -> Result<Allowed, SmDataError> {
        let subscribed = Allowed::subscribed(&self.pdu_session_types);
        let allowed = configured.and(subscribed);
        let selected = allowed.select(requested);
        selected
            .map(|_| allowed)
            .map_err(SmDataError::PduTypeNotSubscribed)
    }

    /// The SSC mode of the session (#2731): the one the UE asked for (`requested`, 0 for
    /// none) if it is subscribed, else the subscribed default, or another subscribed
    /// mode when this SMF does not support that one. `supported` is this SMF's bitmap.
    pub fn select_ssc_mode(&self, requested: u8, supported: u8) -> Result<u8, SmDataError> {
        let usable = |mode: u8| supported & self.ssc_modes & (1 << (mode - 1)) != 0;
        let allowed = supported & self.ssc_modes;
        match requested {
            _ if self.ssc_modes == 0 => Ok(match requested {
                0 => supported.trailing_zeros() as u8 + 1,
                mode => mode,
            }),
            mode @ 1..=3 if usable(mode) => Ok(mode),
            0 => self
                .default_ssc_mode
                .filter(|m| usable(*m))
                .or_else(|| (1..=3).find(|m| usable(*m)))
                .ok_or(SmDataError::SscNotSubscribed { allowed }),
            _ => Err(SmDataError::SscNotSubscribed { allowed }),
        }
    }

    /// Whether anything enforceable was retrieved. A response that parsed but
    /// carried none of these is not an error — the subscription simply states no
    /// override — but it is worth distinguishing from a failed fetch at the call
    /// site, so the log can say which happened.
    pub fn is_empty(&self) -> bool {
        self.sess_ambr_ul_bps.is_none()
            && self.sess_ambr_dl_bps.is_none()
            && self.default_5qi.is_none()
            && self.arp_priority_level.is_none()
    }
}

/// Parse a bit rate as TS 29.571's `BitRate` states it: a decimal number followed
/// by a unit, e.g. `"200 Mbps"`.
///
/// Returns `None` for anything unparseable rather than defaulting to zero: a
/// session AMBR of 0 would police the subscriber's traffic to nothing, which is far
/// worse than falling back to the configured default.
pub fn parse_bit_rate(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    let split = raw
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(raw.len());
    let (value, unit) = raw.split_at(split);
    let value: f64 = value.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let multiplier: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "bps" => 1.0,
        "kbps" => 1e3,
        "mbps" => 1e6,
        "gbps" => 1e9,
        "tbps" => 1e12,
        other => {
            log::warn!("subscribed BitRate '{raw}' has unrecognised unit '{other}'; ignored");
            return None;
        }
    };
    let bps = value * multiplier;
    if bps > u64::MAX as f64 {
        return None;
    }
    Some(bps as u64)
}

/// #1878: whether two S-NSSAI SDs name the same slice differentiator. An SD is 6 hex
/// digits in either case (TS 29.571 §5.4.4.2: "pattern '^[A-Fa-f0-9]{6}$'"), and the
/// value FFFFFF means no SD is associated with the SST (TS 23.003 §28.4.2), the same
/// as an absent one.
pub fn same_sd(a: Option<&str>, b: Option<&str>) -> bool {
    fn norm(sd: Option<&str>) -> Option<String> {
        sd.map(str::to_ascii_lowercase).filter(|s| s != "ffffff")
    }
    norm(a) == norm(b)
}

/// Why the Session Management Subscription data does not allow a session (#2731, TS
/// 23.502 §4.3.2.2.1 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmDataError {
    /// Not known: no UDM found, no answer, an error of the UDM, or an answer that cannot
    /// be read. Temporary, and no statement about the subscriber.
    Unavailable,
    /// The UDM has no such subscriber (404).
    NotFound,
    /// The operator bars packet services for the subscriber (#2973).
    Barred,
    /// #1878: there is data, and none of it is for the session's S-NSSAI.
    SliceNotSubscribed,
    /// Neither the DNN nor the wildcard DNN is subscribed.
    DnnNotSubscribed,
    /// No session of the type is subscribed; the 5GSM cause says which one is.
    PduTypeNotSubscribed(u8),
    /// Neither of the addresses that it may have is there now (#2668), or no UPF for its
    /// frames (#3509).
    NoAddressLeft,
    /// Another session has the static address of the subscription (#2732), or a UPF that may
    /// still forward for one.
    StaticAddressInUse,
    /// The SSC mode is not subscribed; `allowed` is what the UE may ask for.
    SscNotSubscribed { allowed: u8 },
    /// Integrity protection is required (#2666) and the UE has none on NR.
    IntegrityRateTooLow,
    /// The DN-AAA server did not authenticate the UE (#2670), with its EAP Failure.
    NotAuthenticated(Option<crate::secondary_auth::EapResult>),
}

/// Whether `odbPacketServices` in an `sm-data` body bars the session (#2973, TS 29.571
/// §5.7.3.2). It is the same in every entry of a subscriber (TS 29.503 §6.1.6.2.4), so
/// one that has it is enough. This SMF anchors the session in the serving network: of
/// the two roamer bars the one for access points of the visited network is the one that
/// can concern it. `serving_plmn` is (MCC, MNC).
fn barred(json: &serde_json::Value, supi: &str, serving_plmn: Option<(&str, &str)>) -> bool {
    let entries = match json {
        serde_json::Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    let roaming = || {
        serving_plmn.is_some_and(|(mcc, mnc)| {
            supi.strip_prefix("imsi-")
                .is_some_and(|imsi| !imsi.starts_with(&format!("{mcc}{mnc}")))
        })
    };
    entries
        .iter()
        .filter_map(|e| e["odbPacketServices"].as_str())
        .any(|bar| match bar {
            "ALL_PACKET_SERVICES" => true,
            "ROAMER_ACCESS_VPLMN_AP" => roaming(),
            "ROAMER_ACCESS_HPLMN_AP" => false,
            other => {
                log::warn!("sm-data: unknown odbPacketServices '{other}', not applied");
                false
            }
        })
}

/// The configuration for `dnn` in an entry of `sm-data`. The wildcard DNN is a permitted key
/// (TS 29.503). A match wins.
fn dnn_configuration<'a>(entry: &'a serde_json::Value, dnn: &str) -> Option<&'a serde_json::Value> {
    let configs = &entry["dnnConfigurations"];
    let same = |key: &str| crate::event_exposure::same_dnn(key, dnn);
    let named = || Some(configs.as_object()?.iter().find(|(key, _)| same(key))?.1);
    configs.get(dnn).or_else(named).or_else(|| configs.get("*"))
}

/// Whether the subscriber needs a secondary authentication for `dnn` on one of its slices
/// (#2670). `Err` when that cannot be read.
pub(crate) async fn secondary_auth_subscribed(supi: &str, dnn: &str) -> Result<bool, ()> {
    if !enabled() {
        return Ok(false);
    }
    // It comes from the UE, and goes into a URI.
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.');
    if dnn.is_empty() || !dnn.chars().all(safe) {
        return Err(());
    }
    let json = match get_sm_data(supi, dnn).await {
        Ok(json) => json,
        Err(SmDataError::Unavailable) => return Err(()),
        // No subscription to 5GS sessions there.
        Err(_) => return Ok(false),
    };
    let entries = match &json {
        serde_json::Value::Array(entries) => entries.as_slice(),
        one => std::slice::from_ref(one),
    };
    let needs = |entry| dnn_configuration(entry, dnn).is_some_and(|c| c["secondaryAuth"] == true);
    Ok(entries.iter().any(needs))
}

/// Extract the enforceable subscription values for `dnn` out of an `sm-data` body.
///
/// The response is either one `SessionManagementSubscriptionData` or an array of
/// them (one per S-NSSAI); both are accepted, and only the entry for the session's
/// own S-NSSAI is used (#1878: the SD compared in either case). None for it, among
/// entries that name one, is [`SmDataError::SliceNotSubscribed`]: this used to fall
/// back to the FIRST entry, giving the session another slice's Session-AMBR and default
/// 5QI. Entries without a `singleNssai` (required by TS 29.503) are malformed and
/// ignored; a body with nothing else cannot be read. An empty list has no DNN.
/// Inside the entry, `dnnConfigurations` is a
/// map keyed by DNN, and TS 29.503 allows the **wildcard DNN** as a key, so a
/// match is tried first and the wildcard second. Neither: the DNN is not subscribed.
///
/// Split out from the request so every one of those shapes is testable without a
/// UDM — which matters more than usual here, because `dnnConfigurations` being a
/// free-form map means a wrong key lookup silently yields "no subscription" rather
/// than an error.
pub fn parse_sm_data(
    json: &serde_json::Value,
    dnn: &str,
    sst: u8,
    sd: Option<&str>,
) -> Result<SubscribedSmData, SmDataError> {
    let entries: Vec<&serde_json::Value> = match json {
        serde_json::Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    if entries.is_empty() {
        return Err(SmDataError::DnnNotSubscribed);
    }
    let well_formed: Vec<&serde_json::Value> = entries
        .into_iter()
        .filter(|e| e["singleNssai"]["sst"].as_u64().is_some())
        .collect();
    if well_formed.is_empty() {
        return Err(SmDataError::Unavailable);
    }
    let entry = well_formed
        .into_iter()
        .find(|e| {
            let nssai = &e["singleNssai"];
            nssai["sst"].as_u64() == Some(u64::from(sst)) && same_sd(nssai["sd"].as_str(), sd)
        })
        .ok_or(SmDataError::SliceNotSubscribed)?;

    let config = dnn_configuration(entry, dnn).ok_or(SmDataError::DnnNotSubscribed)?;

    let types = &config["pduSessionTypes"];
    let pdu_session_types = std::iter::once(&types["defaultSessionType"])
        .chain(
            types["allowedSessionTypes"]
                .as_array()
                .into_iter()
                .flatten(),
        )
        .filter_map(|t| t.as_str().map(str::to_string))
        .collect();
    let ssc_mode = |v: &serde_json::Value| match v.as_str() {
        Some("SSC_MODE_1") => Some(1u8),
        Some("SSC_MODE_2") => Some(2),
        Some("SSC_MODE_3") => Some(3),
        _ => None,
    };
    let default_ssc_mode = ssc_mode(&config["sscModes"]["defaultSscMode"]);
    let ssc_modes = config["sscModes"]["allowedSscModes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(ssc_mode)
        .chain(default_ssc_mode)
        .fold(0, |modes, mode| modes | 1 << (mode - 1));

    // Not left out when it cannot be read: the session would run without it.
    let up_security = match &config["upSecurity"] {
        serde_json::Value::Null => None,
        v => Some(serde::Deserialize::deserialize(v).map_err(|_| SmDataError::Unavailable)?),
    };

    // Neither: the UE would get another address without a word.
    let static_address = crate::static_address::StaticAddress::of(&config["staticIpAddress"]);
    let static_address = static_address.map_err(|why| {
        log::warn!("sm-data: staticIpAddress cannot be used: {why}");
        SmDataError::Unavailable
    })?;

    let group_ids = entry["internalGroupIds"].as_array();
    let group_ids = group_ids.into_iter().flatten();
    let group_ids = group_ids
        .filter_map(|g| g.as_str().map(str::to_string))
        .collect();

    let (framed_routes, unusable_routes) = crate::framed_routes::FramedRoutes::of(config);
    let ambr = &config["sessionAmbr"];
    let qos = &config["5gQosProfile"];
    Ok(SubscribedSmData {
        group_ids,
        sess_ambr_ul_bps: ambr["uplink"].as_str().and_then(parse_bit_rate),
        sess_ambr_dl_bps: ambr["downlink"].as_str().and_then(parse_bit_rate),
        // 5Qi is 0..=255 in TS 29.571.
        default_5qi: qos["5qi"].as_u64().and_then(|v| u8::try_from(v).ok()),
        arp_priority_level: qos["arp"]["priorityLevel"]
            .as_u64()
            .filter(|p| (1..=15).contains(p))
            .map(|p| p as u8),
        default_qos: SubscribedDefaultQos::parse(qos),
        pdu_session_types,
        default_ssc_mode,
        ssc_modes,
        up_security,
        ethernet: crate::ethernet::Subscribed::of(config),
        static_address,
        framed_routes,
        unusable_routes,
        secondary_auth: config["secondaryAuth"] == true,
        auth_profile: None,
    })
}

/// #1648: the client for a Nudm service operation (UECM registration, SDM get and
/// subscription) at `udm`. With OAuth2 enforcement on it carries an
/// NRF-issued token (TS 33.501 §13.4.1.1.2, TS 29.500 §6.7.3); these used the
/// shared `global_context().get_client` cache, whose clients carry no token, so an
/// OAuth2-required UDM answered every one of them 401.
///
/// Review M1: both arms reuse one client per UDM, and so its pooled connections.
/// Off, it is the shared cache exactly as before; on, the per-peer cached tokened
/// client.
///
/// #2931: for a UDM that the SCP finds, the SCP requests the token.
pub(crate) async fn udm_client(udm: &Producer) -> std::sync::Arc<nextgcore_sbi::client::SbiClient> {
    let (host, port) = match udm {
        Producer::At(host, port) => (host.as_str(), *port),
        Producer::Delegated(wanted) => {
            return std::sync::Arc::new(wanted.client(crate::oauth2_client()))
        }
    };
    match crate::tokened_peer_client(
        nextgcore_sbi::security::sbi_peer_client_config(host, port),
        nextgcore_sbi::types::NfType::Udm,
    ) {
        Some(client) => client,
        None => {
            nextgcore_sbi::context::global_context()
                .get_client(host, port)
                .await
        }
    }
}

/// `Nudm_SDM_Get sm-data` for one DNN (TS 29.503 §5.2.2.2).
///
/// Scoped with `?dnn=` only. `single-nssai` is deliberately omitted for the reason
/// #204 documented at `smf_select_data_path`: its value is JSON, the shared SBI
/// server stores query values without percent-decoding them (issue #65), so a
/// conformantly-encoded value cannot round-trip in-tree. The S-NSSAI is instead
/// matched inside [`parse_sm_data`], which needs no wire support.
///
/// `Ok(None)` only with the leg off: the session runs on the configured default. A UDM
/// that cannot be asked is [`SmDataError::Unavailable`] (#2731), any other `Err` says
/// what is not subscribed.
pub async fn fetch_sm_data(
    supi: &str,
    dnn: &str,
    sst: u8,
    sd: Option<&str>,
    serving_plmn: Option<(&str, &str)>,
) -> Result<Option<SubscribedSmData>, SmDataError> {
    if !enabled() || crate::context::is_pei(supi) {
        return Ok(None);
    }
    let json = get_sm_data(supi, dnn).await?;
    if barred(&json, supi, serving_plmn) {
        return Err(SmDataError::Barred);
    }
    let data = match parse_sm_data(&json, dnn, sst, sd) {
        Ok(data) => data,
        Err(e) => {
            log::warn!(
                "[{supi}] sm-data has nothing usable for DNN {dnn} on S-NSSAI[SST:{sst} \
                 SD:{sd:?}]: {e:?}",
                supi = crate::context::log_ue(&supi)
            );
            return Err(e);
        }
    };
    if data.is_empty() {
        log::info!(
            "[{supi}] sm-data carried no enforceable values for DNN {dnn}: the \
             subscription states no session-AMBR or default 5QI override",
            supi = crate::context::log_ue(&supi)
        );
    } else {
        log::info!(
            "[{supi}] subscribed SM data for DNN {dnn}: {data:?}",
            supi = crate::context::log_ue(&supi)
        );
    }
    Ok(Some(data))
}

/// The `sm-data` of the subscriber for one DNN, as the UDM has it.
async fn get_sm_data(supi: &str, dnn: &str) -> Result<serde_json::Value, SmDataError> {
    let Some(udm) = crate::discover_udm_sdm_endpoint(supi).await else {
        log::warn!(
            "[{supi}] no UDM nudm-sdm endpoint: sm-data cannot be read",
            supi = crate::context::log_ue(&supi)
        );
        return Err(SmDataError::Unavailable);
    };
    let client = udm_client(&udm).await;
    let path = format!("/nudm-sdm/v2/{supi}/sm-data?dnn={dnn}");
    let response = match client.get(&path).await {
        Ok(r) => r,
        Err(e) => {
            log::warn!(
                "[{supi}] Nudm_SDM_Get sm-data for DNN {dnn} failed: {e}",
                supi = crate::context::log_ue(&supi)
            );
            return Err(SmDataError::Unavailable);
        }
    };
    if !response.is_success() {
        log::warn!(
            "[{supi}] Nudm_SDM_Get sm-data for DNN {dnn} returned status {}",
            response.status,
            supi = crate::context::log_ue(&supi)
        );
        // The request names the DNN, and DATA_NOT_FOUND says that the subscriber has no
        // data for it (#2786, TS 29.503 §5.2.2.2.5).
        let cause = |body: &String| {
            let problem = serde_json::from_str::<serde_json::Value>(body).ok()?;
            Some(problem["cause"].as_str()?.to_string())
        };
        let cause = response.http.content.as_ref().and_then(cause);
        return Err(match response.status {
            404 if cause.as_deref() == Some("DATA_NOT_FOUND") => SmDataError::DnnNotSubscribed,
            404 => SmDataError::NotFound,
            _ => SmDataError::Unavailable,
        });
    }
    let body = response.http.content.as_deref().unwrap_or_default();
    match serde_json::from_str(body) {
        Ok(json) => Ok(json),
        Err(e) => {
            log::warn!(
                "[{supi}] sm-data is not valid JSON: {e}",
                supi = crate::context::log_ue(&supi)
            );
            Err(SmDataError::Unavailable)
        }
    }
}

/// `EpsInterworkingIndication` (TS 29.502 `SmContextCreateData.epsInterworkingInd`).
///
/// The AMF tells the SMF, per PDU session, whether it may need to move to EPS and by
/// which mechanism. Before #116 the member was not parsed at all, so every session
/// looked identical to a non-interworking one and the SMF had no basis for registering
/// a `pgwFqdn`.
///
/// The enum is modelled as the OpenAPI defines it rather than as a bool, because the
/// four values are not two: `WITHOUT_N26` and `WITH_N26` differ in *mechanism* and
/// `IWK_NON_3GPP` is a different interface again. Collapsing them would discard the
/// distinction the next issue (#62, the N26 leg) needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum EpsInterworkingInd {
    /// `NONE`, or the member absent — the default. Not the same as "unknown": TS 29.502
    /// gives no default, and an absent indication means the AMF is not asking for
    /// interworking, which is what `NONE` says.
    #[default]
    None,
    /// `WITH_N26` — interworking using the N26 interface (single-registration mode).
    WithN26,
    /// `WITHOUT_N26` — interworking without N26 (the UE may use dual registration).
    WithoutN26,
    /// `IWK_NON_3GPP` — interworking with non-3GPP access.
    IwkNon3gpp,
}

impl EpsInterworkingInd {
    /// Parse the member from an `SmContextCreateData` body.
    ///
    /// An UNRECOGNISED string is `None` rather than an error: the OpenAPI defines the
    /// type as `anyOf [enum, string]` explicitly "to provide forward-compatibility with
    /// future extensions", so a future value must not fail the session — and treating
    /// something unknown as interworking-capable would register a `pgwFqdn` on a guess.
    pub fn from_body(body: &serde_json::Value) -> Self {
        match body.get("epsInterworkingInd").and_then(|v| v.as_str()) {
            Some("WITH_N26") => Self::WithN26,
            Some("WITHOUT_N26") => Self::WithoutN26,
            Some("IWK_NON_3GPP") => Self::IwkNon3gpp,
            Some("NONE") | None => Self::None,
            Some(other) => {
                log::info!(
                    "epsInterworkingInd={other:?} is not a value this build recognises; \
                     treated as NONE (TS 29.502 defines the type as forward-compatible)"
                );
                Self::None
            }
        }
    }

    /// Does this indication mean the session may move to EPS?
    ///
    /// `IWK_NON_3GPP` is EXCLUDED: it is interworking with non-3GPP access, not with
    /// the EPC, so it does not imply an MME will ever look for a PGW-C+SMF.
    pub fn is_interworking(self) -> bool {
        matches!(self, Self::WithN26 | Self::WithoutN26)
    }

    /// The wire spelling, for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::WithN26 => "WITH_N26",
            Self::WithoutN26 => "WITHOUT_N26",
            Self::IwkNon3gpp => "IWK_NON_3GPP",
        }
    }
}

/// The PGW-C+SMF FQDN to register with the UDM, from `SMF_PGW_FQDN`.
///
/// An env var, like every other smfd switch: this daemon has no clap `Args` struct
/// (see `eps_iwk`'s note on why the interworking leg is a runtime switch and not a
/// cargo feature). Blank is treated as unset so an empty value in a compose file does
/// not register an empty FQDN.
pub(crate) fn configured_pgw_fqdn() -> Option<String> {
    std::env::var("SMF_PGW_FQDN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// `Nudm_UECM_Registration` — register as the serving SMF for this PDU session
/// (TS 29.503 §5.3.2.2, `PUT .../registrations/smf-registrations/{pduSessionId}`).
///
/// The four `required` members of `SmfRegistration` are `smfInstanceId`,
/// `pduSessionId`, `singleNssai` and `plmnId`. `plmnId` comes from the serving PLMN
/// the AMF supplied on the create request — **not** from a configured home PLMN:
/// the registration records where the session is being served, and for a roamer
/// those differ.
///
/// Failure is non-fatal and says what it costs: the UDM holds no serving-SMF record
/// for this session, so procedures that resolve the serving SMF through the UDM
/// will not find it. Refusing the session instead would make a UDM outage a total
/// outage.
pub async fn register_as_serving_smf(
    supi: &str,
    pdu_session_id: u8,
    dnn: &str,
    sst: u8,
    sd: Option<&str>,
    plmn: Option<(&str, &str)>,
    eps_interworking: EpsInterworkingInd,
    dereg_callback_uri: Option<&str>,
) -> bool {
    if !enabled() || crate::context::is_pei(supi) {
        return false;
    }
    let Some(udm) = crate::discover_udm_uecm_endpoint(supi).await else {
        log::warn!(
            "[{supi}] no UDM nudm-uecm endpoint: cannot register as serving SMF for \
             PSI {pdu_session_id}, so the UDM holds no serving-SMF record for it",
            supi = crate::context::log_ue(&supi)
        );
        return false;
    };
    let Some((mcc, mnc)) = plmn else {
        // plmnId is `required`. Sending the registration without it would be
        // rejected by a conformant UDM, and inventing a PLMN would record the
        // session as served somewhere it is not.
        log::warn!(
            "[{supi}] the create request carried no serving PLMN: SmfRegistration \
             requires plmnId, so no UECM registration is sent for PSI {pdu_session_id}",
            supi = crate::context::log_ue(&supi)
        );
        return false;
    };

    let body = registration_body(
        pdu_session_id,
        dnn,
        (sst, sd),
        (mcc, mnc),
        eps_interworking,
        dereg_callback_uri,
    );

    // `pgwFqdn` (TS 29.503 `SmfRegistration`, optional) — the non-N26 interworking
    // bootstrap (#116). It is how an MME, resolving the subscriber through the
    // HSS/UDM, finds THIS PGW-C+SMF for a session the UE established on 5GS. Without
    // it the non-N26 path cannot start at all, whatever else is implemented.
    //
    // Sent only when BOTH hold:
    //
    // 1. the AMF said the session is EPS-interworking-capable (`epsInterworkingInd`
    //    `WITH_N26` or `WITHOUT_N26`) -- honouring the indication rather than
    //    registering a PGW FQDN for a session that will never move to EPS; and
    // 2. an FQDN is configured (`SMF_PGW_FQDN`).
    //
    // No FQDN is DERIVED when the variable is unset, and that is deliberate.
    // TS 23.003 §19.4.2.8 fixes the zone (`node.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`)
    // and explicitly places it "into the operator's control", so the leaf label is the
    // operator's to choose -- a name synthesised here would be well-formed and still
    // NXDOMAIN. An MME that resolves a fabricated FQDN and fails is worse off than an
    // MME that finds no `pgwFqdn` and falls back to its own APN-based PGW selection,
    // so the member is omitted and the reason logged.
    if eps_interworking.is_interworking() {
        match configured_pgw_fqdn() {
            Some(fqdn) => {
                log::info!(
                    "[{supi}] PSI {pdu_session_id} is EPS-interworking-capable \
                     (epsInterworkingInd={}): registering pgwFqdn={fqdn} so an MME can \
                     resolve this PGW-C+SMF through the UDM/HSS (TS 29.503 SmfRegistration)",
                    eps_interworking.as_str(),
                    supi = crate::context::log_ue(&supi)
                );
            }
            None => log::warn!(
                "[{supi}] PSI {pdu_session_id} is EPS-interworking-capable \
                 (epsInterworkingInd={}) but SMF_PGW_FQDN is not set, so no pgwFqdn is \
                 registered: an MME cannot resolve this PGW-C+SMF through the UDM/HSS and \
                 will fall back to its own PGW selection. Not synthesised -- TS 23.003 \
                 §19.4.2.8 leaves the leaf label under operator control, so a made-up name \
                 would resolve to nothing",
                eps_interworking.as_str(),
                supi = crate::context::log_ue(&supi)
            ),
        }
    }

    match put_registration(&udm, supi, pdu_session_id, &body).await {
        // 201 (created) and 200/204 (replaced) are all success for a PUT upsert.
        Ok(resp) if resp.is_success() => {
            log::info!(
                "[{supi}] registered as serving SMF for PSI {pdu_session_id} (status {})",
                resp.status,
                supi = crate::context::log_ue(&supi)
            );
            true
        }
        Ok(resp) => {
            log::warn!(
                "[{supi}] Nudm_UECM_Registration for PSI {pdu_session_id} returned status {}: \
                 the UDM holds no serving-SMF record for this session",
                resp.status,
                supi = crate::context::log_ue(&supi)
            );
            false
        }
        Err(e) => {
            log::warn!(
                "[{supi}] Nudm_UECM_Registration for PSI {pdu_session_id} failed: {e}: \
                 the UDM holds no serving-SMF record for this session",
                supi = crate::context::log_ue(&supi)
            );
            false
        }
    }
}

/// The `SmfRegistration` of a PDU session.
pub(crate) fn registration_body(
    pdu_session_id: u8,
    dnn: &str,
    (sst, sd): (u8, Option<&str>),
    (mcc, mnc): (&str, &str),
    eps_interworking: EpsInterworkingInd,
    dereg_callback_uri: Option<&str>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "smfInstanceId": smf_instance_id(),
        "pduSessionId": pdu_session_id,
        "singleNssai": { "sst": sst },
        "plmnId": { "mcc": mcc, "mnc": mnc },
        "dnn": dnn,
    });
    if let Some(sd) = sd {
        body["singleNssai"]["sd"] = serde_json::json!(sd);
    }
    if let Some(uri) = dereg_callback_uri {
        body["deregCallbackUri"] = serde_json::json!(uri);
    }
    if let Some(fqdn) = configured_pgw_fqdn().filter(|_| eps_interworking.is_interworking()) {
        body["pgwFqdn"] = serde_json::json!(fqdn);
    }
    body
}

pub(crate) async fn put_registration(
    udm: &Producer,
    supi: &str,
    pdu_session_id: u8,
    body: &serde_json::Value,
) -> SbiResult<SbiResponse> {
    let path = format!("/nudm-uecm/v1/{supi}/registrations/smf-registrations/{pdu_session_id}");
    let request = SbiRequest::put(path).with_body(
        body.to_string(),
        nextgcore_sbi::constants::content_type::APPLICATION_JSON,
    );
    udm_client(udm).await.send_request(request).await
}

/// `Nudm_UECM_Deregistration` — remove the serving-SMF record when the PDU session
/// is released (issue #293, TS 29.503 §5.3.2.4,
/// `DELETE .../registrations/smf-registrations/{pduSessionId}`).
///
/// #79 added the registration and nothing removed it, so a UDM accumulated
/// serving-SMF records for released sessions. The damage, in order of how badly it
/// bites: a procedure resolving the serving SMF through the UDM resolves a
/// **released** session to this SMF, which answers `404 CONTEXT_NOT_FOUND` at best;
/// a re-established session with the same `pduSessionId` overwrites the stale record,
/// so it self-heals for the common case and is permanent for a `pduSessionId` the UE
/// never reuses; and `udmd`'s store grows without bound for long-lived subscribers.
///
/// The request names this SMF (`smf-instance-id`, Table 6.2.3.5.2.2-1), so that the UDM
/// keeps the record of another SMF that serves the PDU session by now. This SMF is in no NF
/// set, so there is no `smf-set-id`.
///
/// Failure is non-fatal — the session is being released either way — and names the
/// record that is now stale, because that is the only trace an operator gets. `false`: it
/// is to be tried again. A refusal (403) is an answer that another try does not change.
pub async fn deregister_serving_smf(supi: &str, pdu_session_id: u8) -> bool {
    if crate::context::is_pei(supi) {
        return true; // never registered
    }
    if !enabled() {
        return false;
    }
    let Some(udm) = crate::discover_udm_uecm_endpoint(supi).await else {
        log::warn!(
            "[{supi}] no UDM nudm-uecm endpoint: the serving-SMF record for PSI \
             {pdu_session_id} is left behind and will resolve a released session to \
             this SMF",
            supi = crate::context::log_ue(&supi)
        );
        return false;
    };
    let path = format!("/nudm-uecm/v1/{supi}/registrations/smf-registrations/{pdu_session_id}");
    let client = udm_client(&udm).await;
    match client
        .send_request(
            nextgcore_sbi::message::SbiRequest::delete(path)
                .with_param("smf-instance-id", smf_instance_id()),
        )
        .await
    {
        // 204 is the defined answer; 404 means the UDM does not hold it, which is the
        // state this call wanted and not a failure worth reporting as one.
        Ok(resp) if resp.is_success() || resp.status == 404 => {
            log::info!(
                "[{supi}] serving-SMF registration for PSI {pdu_session_id} removed \
                 (status {})",
                resp.status,
                supi = crate::context::log_ue(&supi)
            );
            true
        }
        Ok(resp) if resp.status == 403 => {
            log::warn!(
                "Nudm_UECM_Deregistration for PSI {pdu_session_id} refused: the UDM has the \
                 PDU session at another SMF, or does not take this one for an SMF"
            );
            true
        }
        Ok(resp) => {
            log::warn!(
                "[{supi}] Nudm_UECM_Deregistration for PSI {pdu_session_id} returned \
                 status {}: the serving-SMF record is STALE and will resolve a released \
                 session to this SMF",
                resp.status,
                supi = crate::context::log_ue(&supi)
            );
            false
        }
        Err(e) => {
            log::warn!(
                "[{supi}] Nudm_UECM_Deregistration for PSI {pdu_session_id} failed: {e}: \
                 the serving-SMF record is STALE and will resolve a released session to \
                 this SMF",
                supi = crate::context::log_ue(&supi)
            );
            false
        }
    }
}

/// The registration of a PDU session that the UDM took from this SMF (#3567).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UdmRegistration {
    /// The serving PLMN, MCC and MNC.
    pub plmn: (String, String),
    pub eps_interworking: EpsInterworkingInd,
    /// When the UDM got it last, in UNIX seconds.
    pub at: i64,
    /// The UDM has a later one, of another SMF.
    pub outdated: bool,
}

impl UdmRegistration {
    /// The one that the UDM took just now.
    pub fn now(plmn: (String, String), eps_interworking: EpsInterworkingInd) -> Self {
        Self {
            plmn,
            eps_interworking,
            at: crate::udm_restoration::now(),
            outdated: false,
        }
    }
}

/// An SDM subscription of this SMF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdmSubscription {
    pub id: String,
    /// The UDM that has it. `None` when the SCP found it and the answer does not name it
    /// (#2931).
    pub udm: Option<(String, u16)>,
    /// `None` when the UDM names none (#2733).
    pub expiry: Option<SdmExpiry>,
}

/// The expiry that the UDM confirmed for a subscription (#2733), in UNIX seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SdmExpiry {
    pub at: i64,
    /// When this SMF asks for a later one.
    pub renew_at: i64,
}

impl SdmExpiry {
    /// `at`, as confirmed at `now`. One in the past, of a UDM with another time, is not renewed
    /// at once: the next one would be over, too.
    pub(crate) fn confirmed(at: i64, now: i64) -> Self {
        let wait = match at.saturating_sub(now) {
            left @ 1.. => left - left / 4,
            _ => crate::sdm_renewal::SUBSCRIBE_AGAIN,
        };
        Self {
            at,
            renew_at: now + wait,
        }
    }

    /// `expires` of the `SdmSubscription` in `answer`.
    fn of(answer: &SbiResponse) -> Option<Self> {
        let content = answer.http.content.as_deref()?;
        let content: serde_json::Value = serde_json::from_str(content).ok()?;
        let at = nextgcore_sbi::datetime::rfc3339_to_epoch_signed(content["expires"].as_str()?)?;
        Some(Self::confirmed(at, crate::udm_restoration::now()))
    }
}

/// The lifetime that this SMF proposes for a subscription, in seconds. The UDM may confirm a
/// shorter one.
const SDM_LIFETIME: i64 = 86_400;

fn proposed_expiry() -> String {
    nextgcore_sbi::datetime::epoch_to_rfc3339_signed(crate::udm_restoration::now() + SDM_LIFETIME)
}

/// Ask the UDM for a later expiry of `subscription` (`Nudm_SDM_ModifySubscription`, TS 29.503
/// §5.2.2.7.2). `None` without a UDM.
pub(crate) async fn renew_subscription(
    supi: &str,
    subscription: &SdmSubscription,
) -> Option<SbiResult<SbiResponse>> {
    let id = &subscription.id;
    let body = serde_json::json!({ "expires": proposed_expiry() });
    let request = SbiRequest::patch(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}"))
        .with_body(body.to_string(), "application/merge-patch+json");
    send_about(supi, subscription, request).await
}

/// Send a request about `subscription` to the UDM that has it, if that one is known (#2931).
/// Another one is asked only when nothing can have arrived there: a UDM that got the request
/// and gave no answer is not gone. `None` without a UDM.
async fn send_about(
    supi: &str,
    subscription: &SdmSubscription,
    request: SbiRequest,
) -> Option<SbiResult<SbiResponse>> {
    if let Some((host, port)) = &subscription.udm {
        let udm = Producer::At(host.clone(), *port);
        let answer = udm_client(&udm).await.send_request(request.clone()).await;
        match &answer {
            Err(e) if e.may_go_elsewhere(&request.header.method) => {}
            _ => return Some(answer),
        }
    }
    let udm = crate::discover_udm_sdm_endpoint(supi).await?;
    Some(udm_client(&udm).await.send_request(request).await)
}

/// The expiry after a successful `answer` to [`renew_subscription`]. One without a content
/// (204) took what was proposed.
pub(crate) fn renewed_expiry(answer: &SbiResponse) -> Option<SdmExpiry> {
    if answer.status == 204 {
        let now = crate::udm_restoration::now();
        return Some(SdmExpiry::confirmed(now + SDM_LIFETIME, now));
    }
    SdmExpiry::of(answer)
}

/// `Nudm_SDM_Subscribe` — ask the UDM to notify this SMF when the subscriber's SM
/// data changes (issue #293, TS 29.503 §5.2.2.3,
/// `POST /nudm-sdm/v2/{supi}/sdm-subscriptions`).
///
/// Returns the subscription with its id, taken from the `Location` header the UDM must send
/// (TS 29.503 §5.2.2.3.1), so the release path can delete the resource it created.
/// `None` on any failure: a session without a subscription is a working session whose
/// QoS simply does not follow a mid-session administrative edit, which is exactly the
/// pre-#293 behaviour.
///
/// **The order matters and is the reason #79 left this out.** Subscribing creates a
/// resource on the UDM whose notifications go to a callback URI, so a subscription
/// sent by an SMF that serves no notification handler creates a resource that
/// notifies into a `404` — strictly worse than not subscribing, because the UDM then
/// retries against us. The handler
/// (`nsmf-callback/v1/{smContextRef}/sdm-notify/{token}`, #1518) is therefore part of this same
/// change, and `callback_uri` is the caller's proof that it has one.
///
/// #2770: `registered` says that the UDM took this SMF's registration for the PDU
/// session. The subscription then ends with the last one of them
/// (`implicitUnsubscribe`, TS 29.503 Table 6.1.6.2.3-1); the release still deletes
/// it. Without a registration there is nothing it could end with, so an expiry is proposed
/// instead (#2733). [`crate::sdm_renewal`] renews one that the UDM confirms.
pub async fn subscribe_sm_data(
    supi: &str,
    callback_uri: &str,
    dnn: &str,
    sst: u8,
    sd: Option<&str>,
    registered: bool,
) -> Option<SdmSubscription> {
    if !enabled() || crate::context::is_pei(supi) {
        return None;
    }
    let udm = crate::discover_udm_sdm_endpoint(supi).await?;

    let body = subscription_body(supi, callback_uri, dnn, (sst, sd), registered);
    let response = match post_subscription(&udm, supi, &body).await {
        Ok(resp) => resp,
        Err(e) => {
            log::warn!(
                "[{supi}] Nudm_SDM_Subscribe failed: {e}. Subscription changes will not \
                 reach this session until it re-establishes.",
                supi = crate::context::log_ue(&supi)
            );
            return None;
        }
    };
    if !response.is_success() {
        log::warn!(
            "[{supi}] Nudm_SDM_Subscribe returned status {}. Subscription changes will \
             not reach this session until it re-establishes.",
            response.status,
            supi = crate::context::log_ue(&supi)
        );
        return None;
    }
    let made = subscription_of(&udm, &response);
    match &made {
        Some(SdmSubscription { id, .. }) => {
            log::info!(
                "[{supi}] subscribed to SM data changes (subscription {id})",
                supi = crate::context::log_ue(&supi)
            );
        }
        None => {
            // A subscription whose id we do not know is a resource we can never
            // delete: an orphan on the UDM, notifying a callback whose session is
            // gone. Reported rather than stored as an empty string.
            log::warn!(
                "[{supi}] Nudm_SDM_Subscribe succeeded but named no subscription id \
                 (no Location header): the subscription is an ORPHAN this SMF cannot delete",
                supi = crate::context::log_ue(&supi)
            );
        }
    }
    made
}

/// The `SdmSubscription` of a session to its SM data.
pub(crate) fn subscription_body(
    supi: &str,
    callback_uri: &str,
    dnn: &str,
    (sst, sd): (u8, Option<&str>),
    registered: bool,
) -> serde_json::Value {
    // `nfInstanceId`, `callbackReference` and `monitoredResourceUris` are the three
    // `required` members of SdmSubscription (TS 29.503). The monitored URI is the
    // same `sm-data` resource `fetch_sm_data` reads. It has no query parameters: `singleNssai`
    // and `dnn`, the Network Identifier only, are there for the filtering (#2733).
    let mut slice = serde_json::json!({ "sst": sst });
    if let Some(sd) = sd {
        slice["sd"] = sd.into();
    }
    let mut body = serde_json::json!({
        "nfInstanceId": smf_instance_id(),
        "callbackReference": callback_uri,
        "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/sm-data")],
        "singleNssai": slice,
        "dnn": crate::event_exposure::split_dnn(dnn).0,
    });
    if registered {
        body["implicitUnsubscribe"] = true.into();
    } else {
        body["expires"] = proposed_expiry().into();
    }
    body
}

pub(crate) async fn post_subscription(
    udm: &Producer,
    supi: &str,
    body: &serde_json::Value,
) -> SbiResult<SbiResponse> {
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions");
    let request = SbiRequest::post(path).with_body(
        body.to_string(),
        nextgcore_sbi::constants::content_type::APPLICATION_JSON,
    );
    udm_client(udm).await.send_request(request).await
}

/// The subscription that `udm` made, by its answer; `None` when that names no id.
pub(crate) fn subscription_of(udm: &Producer, response: &SbiResponse) -> Option<SdmSubscription> {
    let location = response.http.get_header("Location").map(String::as_str);
    let id = subscription_id_from_location(location).or_else(|| {
        let content = response.http.content.as_deref()?;
        let content = serde_json::from_str::<serde_json::Value>(content).ok()?;
        content["subscriptionId"].as_str().map(str::to_string)
    })?;
    let named = match udm.of_answer(response) {
        Producer::At(host, port) => Some((host, port)),
        Producer::Delegated(_) => None,
    };
    Some(SdmSubscription {
        id,
        udm: named,
        expiry: SdmExpiry::of(response),
    })
}

/// Take the last non-empty path segment of a `Location` header as the resource id.
///
/// Separated so the shapes a conformant UDM may send are testable: an absolute URI,
/// a relative path, and a path with a trailing slash all name the same id, and
/// `udmd` itself answers with a relative one.
pub fn subscription_id_from_location(location: Option<&str>) -> Option<String> {
    let raw = location?.split('?').next().unwrap_or_default();
    raw.trim_end_matches('/')
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .map(str::to_string)
}

/// `Nudm_SDM_Unsubscribe` — delete the subscription created at establishment
/// (issue #293, TS 29.503 §5.2.2.4,
/// `DELETE /nudm-sdm/v2/{supi}/sdm-subscriptions/{subscriptionId}`).
///
/// Non-fatal, and the consequence named on failure is the one that matters: the
/// subscription outlives the session, so the UDM keeps notifying a callback URI whose
/// `smContextRef` no longer resolves.
///
/// It goes to the UDM that has the subscription (`send_about`).
pub async fn unsubscribe_sm_data(supi: &str, subscription: &SdmSubscription) -> bool {
    if !enabled() {
        return false;
    }
    let subscription_id = &subscription.id;
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{subscription_id}");
    let request = nextgcore_sbi::message::SbiRequest::delete(path);
    let Some(answer) = send_about(supi, subscription, request).await else {
        log::warn!(
            "[{supi}] no UDM nudm-sdm endpoint: SDM subscription {subscription_id} is \
             left behind and will notify a callback whose session is gone",
            supi = crate::context::log_ue(&supi)
        );
        return false;
    };
    unsubscribed(supi, subscription_id, answer)
}

/// End `old`, which `new` took the place of (#4048): once, at the UDM that made it, or at the
/// one of `new` if that is not known. Another one is not looked for: after a restart of a UDM
/// that would be a search at the NRF for each session, and the subscription is lost there.
pub(crate) async fn end_replaced_subscription(
    supi: &str,
    old: &SdmSubscription,
    new: &SdmSubscription,
) {
    let Some((host, port)) = old.udm.as_ref().or(new.udm.as_ref()) else {
        return;
    };
    let udm = Producer::At(host.clone(), *port);
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{}", old.id);
    let request = nextgcore_sbi::message::SbiRequest::delete(path);
    let what = match udm_client(&udm).await.send_request(request).await {
        Ok(answer) => format!("status {}", answer.status),
        Err(e) => e.to_string(),
    };
    log::debug!(
        "[{supi}] the end of the replaced SDM subscription {}: {what}",
        old.id,
        supi = crate::context::log_ue(&supi)
    );
}

/// Whether `answer` to a `Nudm_SDM_Unsubscribe` says that the subscription is gone.
fn unsubscribed(
    supi: &str,
    subscription_id: &str,
    answer: nextgcore_sbi::error::SbiResult<nextgcore_sbi::message::SbiResponse>,
) -> bool {
    match answer {
        Ok(resp) if resp.is_success() || resp.status == 404 => {
            log::info!(
                "[{supi}] SDM subscription {subscription_id} deleted",
                supi = crate::context::log_ue(&supi)
            );
            true
        }
        Ok(resp) => {
            log::warn!(
                "[{supi}] Nudm_SDM_Unsubscribe({subscription_id}) returned status {}: the \
                 subscription outlives its session and will notify a dead callback",
                resp.status,
                supi = crate::context::log_ue(&supi)
            );
            false
        }
        Err(e) => {
            log::warn!(
                "[{supi}] Nudm_SDM_Unsubscribe({subscription_id}) failed: {e}: the \
                 subscription outlives its session and will notify a dead callback",
                supi = crate::context::log_ue(&supi)
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subscription_id_is_the_last_segment_of_whatever_location_shape_arrives() {
        assert_eq!(
            subscription_id_from_location(Some(
                "http://udm:7777/nudm-sdm/v2/imsi-1/sdm-subscriptions/sub-42"
            )),
            Some("sub-42".to_string())
        );
        assert_eq!(
            subscription_id_from_location(Some("/nudm-sdm/v2/imsi-1/sdm-subscriptions/sub-42")),
            Some("sub-42".to_string())
        );
        assert_eq!(
            subscription_id_from_location(Some("/nudm-sdm/v2/imsi-1/sdm-subscriptions/sub-42/")),
            Some("sub-42".to_string()),
            "a trailing slash names the same resource"
        );
        assert_eq!(
            subscription_id_from_location(Some("/sdm-subscriptions/sub-42?expires=1")),
            Some("sub-42".to_string()),
            "a query string is not part of the id"
        );
        assert_eq!(subscription_id_from_location(None), None);
        assert_eq!(subscription_id_from_location(Some("")), None);
        assert_eq!(subscription_id_from_location(Some("/")), None);
    }

    #[test]
    fn bit_rates_parse_in_every_unit_and_refuse_nonsense() {
        assert_eq!(parse_bit_rate("200 Mbps"), Some(200_000_000));
        assert_eq!(parse_bit_rate("1Gbps"), Some(1_000_000_000));
        assert_eq!(parse_bit_rate("500 Kbps"), Some(500_000));
        assert_eq!(parse_bit_rate("64 bps"), Some(64));
        assert_eq!(parse_bit_rate("1.5 Mbps"), Some(1_500_000));
        // A unit we do not know must yield None, not a silent 1x multiplier: a
        // subscription meaning gigabits enforced as bits would police a subscriber
        // to nothing.
        assert_eq!(parse_bit_rate("200 Zbps"), None);
        assert_eq!(parse_bit_rate(""), None);
        assert_eq!(parse_bit_rate("Mbps"), None);
        assert_eq!(parse_bit_rate("-5 Mbps"), None);
    }

    fn sm_data_body() -> serde_json::Value {
        serde_json::json!({
            "singleNssai": { "sst": 1, "sd": "010203" },
            "dnnConfigurations": {
                "internet": {
                    "pduSessionTypes": { "defaultSessionType": "IPV4" },
                    "sscModes": { "defaultSscMode": "SSC_MODE_1" },
                    "sessionAmbr": { "uplink": "100 Mbps", "downlink": "500 Mbps" },
                    "5gQosProfile": {
                        "5qi": 7,
                        "arp": { "priorityLevel": 3, "preemptCap": "NOT_PREEMPT",
                                 "preemptVuln": "PREEMPTABLE" }
                    }
                }
            }
        })
    }

    #[test]
    fn sm_data_yields_the_subscribed_ambr_and_default_5qi_for_the_right_dnn() {
        let data = parse_sm_data(&sm_data_body(), "internet", 1, Some("010203")).unwrap();
        assert_eq!(data.sess_ambr_ul_bps, Some(100_000_000));
        assert_eq!(data.sess_ambr_dl_bps, Some(500_000_000));
        assert_eq!(data.default_5qi, Some(7));
        assert_eq!(data.arp_priority_level, Some(3));
        assert!(!data.is_empty());

        // A DNN the subscription does not configure is not subscribed (#2731) --
        // NOT another DNN's values, which is what a "take the first entry" lookup
        // over a map would do.
        assert_eq!(
            parse_sm_data(&sm_data_body(), "ims", 1, Some("010203")),
            Err(SmDataError::DnnNotSubscribed),
            "an unconfigured DNN must not inherit another DNN's subscription"
        );
    }

    /// TS 29.503 allows the wildcard DNN as a `dnnConfigurations` key, and it is
    /// the fallback rather than the winner: an exact entry must beat it.
    #[test]
    fn the_wildcard_dnn_is_a_fallback_and_never_beats_an_exact_entry() {
        let body = serde_json::json!({
            "singleNssai": { "sst": 1 },
            "dnnConfigurations": {
                "*": { "sessionAmbr": { "uplink": "1 Mbps", "downlink": "1 Mbps" } },
                "internet": { "sessionAmbr": { "uplink": "100 Mbps", "downlink": "500 Mbps" } }
            }
        });
        assert_eq!(
            parse_sm_data(&body, "internet", 1, None)
                .unwrap()
                .sess_ambr_ul_bps,
            Some(100_000_000),
            "the exact DNN entry must win"
        );
        assert_eq!(
            parse_sm_data(&body, "anything-else", 1, None)
                .unwrap()
                .sess_ambr_ul_bps,
            Some(1_000_000),
            "an unlisted DNN falls back to the wildcard"
        );
    }

    /// An array response is one entry per S-NSSAI, and the matching one must be
    /// chosen: taking the first would apply another slice's subscription.
    #[test]
    fn an_array_response_selects_the_matching_snssai() {
        let body = serde_json::json!([
            {
                "singleNssai": { "sst": 2 },
                "dnnConfigurations": { "internet": {
                    "sessionAmbr": { "uplink": "1 Mbps", "downlink": "1 Mbps" } } }
            },
            {
                "singleNssai": { "sst": 1, "sd": "010203" },
                "dnnConfigurations": { "internet": {
                    "sessionAmbr": { "uplink": "100 Mbps", "downlink": "500 Mbps" } } }
            }
        ]);
        assert_eq!(
            parse_sm_data(&body, "internet", 1, Some("010203"))
                .unwrap()
                .sess_ambr_ul_bps,
            Some(100_000_000),
            "the entry for the session's own S-NSSAI must be chosen, not the first"
        );
        assert_eq!(
            parse_sm_data(&body, "internet", 2, None)
                .unwrap()
                .sess_ambr_ul_bps,
            Some(1_000_000)
        );
    }

    /// #1878: an SD is hex in either case (TS 29.571 §5.4.4.2), so an entry the UDM
    /// spells in upper case is the session's own; and FFFFFF is no SD (TS 23.003
    /// §28.4.2).
    ///
    /// REVERT-VERIFIED: with the case-sensitive compare back, this fails: the
    /// upper-case entry is not the session's slice.
    #[test]
    fn the_sd_is_matched_in_either_case_1878() {
        let body = serde_json::json!([{
            "singleNssai": { "sst": 1, "sd": "0A0B0C" },
            "dnnConfigurations": { "internet": {
                "sessionAmbr": { "uplink": "100 Mbps", "downlink": "500 Mbps" } } }
        }]);
        assert_eq!(
            parse_sm_data(&body, "internet", 1, Some("0a0b0c")).map(|d| d.sess_ambr_ul_bps),
            Ok(Some(100_000_000))
        );
        assert!(same_sd(Some("FFFFFF"), None), "FFFFFF is no SD");
        assert!(same_sd(Some("ffffff"), None));
        assert!(!same_sd(Some("010203"), None), "an SD is not no SD");
        assert!(!same_sd(Some("010203"), Some("010204")));
    }

    /// #1878: with entries for other slices only, the session's slice is not
    /// subscribed. It used to take the FIRST entry: another slice's AMBR and 5QI.
    ///
    /// REVERT-VERIFIED: with the fall-back to the first entry restored, this fails:
    /// SST 1 SD 010203 is given SST 2's 1 Mbps.
    #[test]
    fn no_entry_for_the_sessions_slice_is_not_subscribed_1878() {
        let other = serde_json::json!([{
            "singleNssai": { "sst": 2 },
            "dnnConfigurations": { "internet": {
                "sessionAmbr": { "uplink": "1 Mbps", "downlink": "1 Mbps" },
                "5gQosProfile": { "5qi": 8 } } }
        }]);
        assert_eq!(
            parse_sm_data(&other, "internet", 1, Some("010203")),
            Err(SmDataError::SliceNotSubscribed)
        );
        // Same SST, another SD; and an SD where the entry has none.
        let other_sd = serde_json::json!({ "singleNssai": { "sst": 1, "sd": "010204" },
            "dnnConfigurations": { "internet": {} } });
        assert_eq!(
            parse_sm_data(&other_sd, "internet", 1, Some("010203")),
            Err(SmDataError::SliceNotSubscribed)
        );
        let no_sd = serde_json::json!({ "singleNssai": { "sst": 1 },
            "dnnConfigurations": { "internet": {} } });
        assert_eq!(
            parse_sm_data(&no_sd, "internet", 1, Some("010203")),
            Err(SmDataError::SliceNotSubscribed)
        );
        // #2731: no entries are no subscription, malformed ones say nothing.
        for (body, why) in [
            (serde_json::json!([]), SmDataError::DnnNotSubscribed),
            (serde_json::json!({}), SmDataError::Unavailable),
            (serde_json::json!([{}]), SmDataError::Unavailable),
        ] {
            assert_eq!(
                parse_sm_data(&body, "internet", 1, Some("010203")),
                Err(why),
                "{body}"
            );
        }
    }

    #[test]
    fn a_malformed_or_empty_configuration_yields_nothing_rather_than_zero() {
        for body in [
            serde_json::json!({ "singleNssai": { "sst": 1 },
                                "dnnConfigurations": { "internet": {} } }),
            // An AMBR whose units are unrecognisable: better no override than a 0.
            serde_json::json!({ "singleNssai": { "sst": 1 },
                                "dnnConfigurations": { "internet": {
                                    "sessionAmbr": { "uplink": "lots", "downlink": "more" } } } }),
        ] {
            let data = parse_sm_data(&body, "internet", 1, None).unwrap();
            assert!(data.is_empty(), "expected nothing enforceable from {body}");
            assert_ne!(
                data.sess_ambr_ul_bps,
                Some(0),
                "a zero AMBR would police the subscriber to nothing"
            );
        }

        // An out-of-range ARP priority level is dropped rather than clamped: the
        // value is meaningless, and clamping would invent a priority.
        let body = serde_json::json!({ "singleNssai": { "sst": 1 },
            "dnnConfigurations": { "internet": {
                "5gQosProfile": { "5qi": 9, "arp": { "priorityLevel": 0 } } } } });
        let data = parse_sm_data(&body, "internet", 1, None).unwrap();
        assert_eq!(data.default_5qi, Some(9));
        assert_eq!(data.arp_priority_level, None);
    }

    #[tokio::test]
    async fn a_disabled_leg_neither_fetches_nor_registers() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        set_for_test(false);
        assert_eq!(
            fetch_sm_data("imsi-1", "internet", 1, None, None).await,
            Ok(None)
        );
        assert!(
            !register_as_serving_smf(
                "imsi-1",
                5,
                "internet",
                1,
                None,
                Some(("001", "01")),
                EpsInterworkingInd::None,
                None
            )
            .await
        );
    }
    /// #79 criterion 1, on the wire: the SMF really performs
    /// `Nudm_UECM_Registration` and `Nudm_SDM_Get sm-data`.
    ///
    /// The recorded `(method, path, body)` is the assertion. Neither operation had
    /// ANY caller before this — `rg smf-registrations` across `src/` was empty — so
    /// a test that only checked the returned value would pass against a function
    /// that answered from nowhere.
    #[tokio::test]
    async fn the_smf_registers_with_the_udm_and_fetches_sm_data() {
        use nextgcore_sbi::message::{SbiRequest, SbiResponse};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::net::SocketAddr;

        // Loopback plaintext peer: the default SbiProfile is Production and would
        // refuse the connection, failing this test for an unrelated reason.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // TWO locks, and both are needed: the switch, and the `UDM_SBI_*`
        // environment this test re-points at its own loopback UDM. The second is
        // the crate-root one `main.rs`'s #204 tests also take — a lock of this
        // module's own would be a second disjoint agreement about one variable, and
        // that is exactly how this test first flaked.
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        set_for_test(true);

        // `(method, path, body, dnn-query-param)`. The fourth field exists because
        // the shared SBI server STRIPS the query string from `header.uri` and
        // delivers pairs in `http.params`, so asserting the scoping against the URI
        // would assert something the server never puts there.
        #[allow(clippy::type_complexity)]
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String, String, String)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let udm = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port))),
            port_listener,
        );
        udm.start(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap_or_else(|e| e.into_inner()).push((
                    req.header.method.clone(),
                    req.header.uri.clone(),
                    req.http.content.clone().unwrap_or_default(),
                    req.http.get_param("dnn").cloned().unwrap_or_default(),
                ));
                if req.header.uri.contains("/sm-data") {
                    return SbiResponse::with_status(200)
                        .with_json_body(&sm_data_body())
                        .unwrap_or_else(|_| SbiResponse::with_status(200));
                }
                SbiResponse::with_status(201)
            }
        })
        .await
        .expect("udm start");

        // Both legs discover the UDM through the env fallback, which names one UDM
        // for every nudm service (see `discover_udm_service_endpoint`).
        std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDM_SBI_PORT", port.to_string());

        let supi = "imsi-001010000000079";
        assert!(
            register_as_serving_smf(
                supi,
                5,
                "internet",
                1,
                Some("010203"),
                Some(("001", "01")),
                EpsInterworkingInd::None,
                None
            )
            .await,
            "the UECM registration must succeed against a 201"
        );
        let data = fetch_sm_data(supi, "internet", 1, Some("010203"), None)
            .await
            .expect("the session's slice is subscribed")
            .expect("sm-data must be fetched");
        assert_eq!(data.sess_ambr_ul_bps, Some(100_000_000));
        assert_eq!(data.default_5qi, Some(7));

        let requests = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();

        // Matched by SUPI as well as by resource: this loopback server is reachable
        // by any sibling test that reads `UDM_SBI_*` (the create path fetches the
        // subscribed default DNN from it), so a bare "find a registration" could
        // pick up a request this test did not make.
        let reg = requests
            .iter()
            .find(|(_, uri, _, _)| uri.contains("smf-registrations") && uri.contains(supi))
            .unwrap_or_else(|| panic!("a UECM registration must be sent, got {requests:?}"));
        assert_eq!(reg.0, "PUT", "TS 29.503 §5.3.2.2 registers with a PUT");
        assert_eq!(
            reg.1, "/nudm-uecm/v1/imsi-001010000000079/registrations/smf-registrations/5",
            "the resource is per PDU session"
        );
        let body: serde_json::Value = serde_json::from_str(&reg.2).expect("json");
        // The four `required` members of SmfRegistration.
        for required in ["smfInstanceId", "pduSessionId", "singleNssai", "plmnId"] {
            assert!(
                body.get(required).is_some(),
                "SmfRegistration.{required} is required, got {body}"
            );
        }
        assert_eq!(body["pduSessionId"], serde_json::json!(5));
        assert_eq!(body["singleNssai"]["sst"], serde_json::json!(1));
        assert_eq!(body["singleNssai"]["sd"], serde_json::json!("010203"));
        assert_eq!(body["plmnId"]["mcc"], serde_json::json!("001"));
        assert!(
            body["smfInstanceId"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "smfInstanceId must be a real value, not an empty string"
        );

        let sdm = requests
            .iter()
            .find(|(_, uri, _, _)| uri.ends_with("/sm-data") && uri.contains(supi))
            .unwrap_or_else(|| panic!("an sm-data GET must be sent, got {requests:?}"));
        assert_eq!(sdm.0, "GET");
        assert_eq!(
            sdm.1, "/nudm-sdm/v2/imsi-001010000000079/sm-data",
            "Nudm_SDM is at v2, unlike the other Nudm services"
        );
        assert_eq!(
            sdm.3, "internet",
            "the request must be scoped to the session's DNN. `single-nssai` is \
             deliberately omitted -- see `fetch_sm_data`"
        );

        // A registration with no serving PLMN is NOT sent: plmnId is required, and
        // inventing one would record the session as served somewhere it is not.
        seen.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert!(
            !register_as_serving_smf(
                supi,
                6,
                "internet",
                1,
                None,
                None,
                EpsInterworkingInd::None,
                None
            )
            .await
        );
        let after = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            !after
                .iter()
                .any(|(_, uri, _, _)| uri.contains("smf-registrations") && uri.contains(supi)),
            "no PLMN means no registration on the wire, got {after:?}"
        );

        set_for_test(false);
        std::env::remove_var("UDM_SBI_ADDR");
        std::env::remove_var("UDM_SBI_PORT");
        udm.stop().await.expect("stop");
    }
    /// #116 criterion 3 (the parse half): `epsInterworkingInd` is read as the four
    /// values TS 29.502 defines, and only the two that mean EPS count as interworking.
    #[test]
    fn eps_interworking_ind_is_parsed_as_ts29502_defines_it() {
        let of = |v: serde_json::Value| EpsInterworkingInd::from_body(&v);
        assert_eq!(
            of(serde_json::json!({})),
            EpsInterworkingInd::None,
            "an absent member is NONE: TS 29.502 gives no default, and absent means the \
             AMF is not asking for interworking"
        );
        assert_eq!(
            of(serde_json::json!({"epsInterworkingInd": "NONE"})),
            EpsInterworkingInd::None
        );
        assert_eq!(
            of(serde_json::json!({"epsInterworkingInd": "WITH_N26"})),
            EpsInterworkingInd::WithN26
        );
        assert_eq!(
            of(serde_json::json!({"epsInterworkingInd": "WITHOUT_N26"})),
            EpsInterworkingInd::WithoutN26
        );
        assert_eq!(
            of(serde_json::json!({"epsInterworkingInd": "IWK_NON_3GPP"})),
            EpsInterworkingInd::IwkNon3gpp
        );
        assert_eq!(
            of(serde_json::json!({"epsInterworkingInd": "SOMETHING_REL20"})),
            EpsInterworkingInd::None,
            "an unrecognised value is NONE, not an error: the OpenAPI defines the type \
             as anyOf[enum, string] expressly for forward compatibility, and treating \
             something unknown as interworking would register a pgwFqdn on a guess"
        );

        assert!(EpsInterworkingInd::WithN26.is_interworking());
        assert!(EpsInterworkingInd::WithoutN26.is_interworking());
        assert!(
            !EpsInterworkingInd::IwkNon3gpp.is_interworking(),
            "IWK_NON_3GPP is interworking with NON-3GPP access, not with the EPC: no MME \
             will ever look for a PGW-C+SMF because of it"
        );
        assert!(!EpsInterworkingInd::None.is_interworking());
    }

    /// The deregistration names this SMF. A 403 and a 404 end it, a 503 does not.
    #[tokio::test]
    async fn the_uecm_deregistration_names_this_smf() {
        use nextgcore_sbi::message::{SbiRequest, SbiResponse};
        use std::sync::{Arc, Mutex};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        set_for_test(true);
        let seen: Arc<Mutex<Vec<(String, Option<String>)>>> = Arc::default();
        let sink = seen.clone();
        let statuses = Arc::new(Mutex::new(vec![503, 404, 403, 204]));
        let (_udm, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let smf = req.http.get_param("smf-instance-id").cloned();
                let what = format!("{} {}", req.header.method, req.header.uri);
                sink.lock().unwrap().push((what, smf));
                let status = statuses.lock().unwrap().pop().unwrap_or(500);
                async move { SbiResponse::with_status(status) }
            })
            .await;
        std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDM_SBI_PORT", addr.port().to_string());
        let mut ended = Vec::new();
        for _ in 0..4 {
            ended.push(deregister_serving_smf("imsi-001010000000117", 5).await);
        }
        assert_eq!(ended, [true, true, true, false], "204, 403, 404, 503");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 4);
        for (what, smf) in seen {
            assert!(what.starts_with("DELETE "), "{what}");
            assert!(what.contains("/smf-registrations/5"), "{what}");
            assert_eq!(smf.as_deref(), Some(smf_instance_id()));
        }
    }

    /// #116 criterion 3 (the wire half): the UECM registration carries `pgwFqdn` for an
    /// EPS-interworking session, and does NOT for a session the AMF did not mark.
    ///
    /// The recorded request body is the assertion, for the reason #79's test gives: a
    /// return-value check would pass against a function that sent nothing.
    #[tokio::test]
    async fn the_uecm_registration_carries_pgw_fqdn_only_for_an_interworking_session() {
        use nextgcore_sbi::message::{SbiRequest, SbiResponse};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::net::SocketAddr;

        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // The switch, the UDM_SBI_* environment AND `SMF_PGW_FQDN` are all
        // process-global; one lock covers all of them (#308 -- a second lock would be a
        // second disjoint agreement about the same variables).
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        set_for_test(true);

        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (l, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let udm = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port))),
            l,
        );
        udm.start(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                if req.header.uri.contains("smf-registrations") {
                    sink.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(req.http.content.clone().unwrap_or_default());
                }
                SbiResponse::with_status(201)
            }
        })
        .await
        .expect("udm start");
        std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDM_SBI_PORT", port.to_string());
        std::env::set_var(
            "SMF_PGW_FQDN",
            "topon.smf-pgw.node.epc.mnc01.mcc001.3gppnetwork.org",
        );

        let supi = "imsi-001010000000116";
        // An EPS-interworking session: pgwFqdn present, so an MME resolving this
        // subscriber through the HSS/UDM can find this PGW-C+SMF.
        assert!(
            register_as_serving_smf(
                supi,
                5,
                "internet",
                1,
                None,
                Some(("001", "01")),
                EpsInterworkingInd::WithoutN26,
                None
            )
            .await
        );
        let bodies = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let body: serde_json::Value =
            serde_json::from_str(bodies.last().expect("a registration was sent")).expect("json");
        assert_eq!(
            body["pgwFqdn"],
            serde_json::json!("topon.smf-pgw.node.epc.mnc01.mcc001.3gppnetwork.org"),
            "SmfRegistration.pgwFqdn must carry the configured FQDN verbatim (TS 29.503)"
        );
        // Still a conformant registration: the four `required` members survive.
        for required in ["smfInstanceId", "pduSessionId", "singleNssai", "plmnId"] {
            assert!(
                body.get(required).is_some(),
                "SmfRegistration.{required} is required, got {body}"
            );
        }

        // A session the AMF did NOT mark for interworking: no pgwFqdn. Registering one
        // would advertise an EPS path for a session that will never take it.
        seen.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert!(
            register_as_serving_smf(
                supi,
                6,
                "internet",
                1,
                None,
                Some(("001", "01")),
                EpsInterworkingInd::None,
                None
            )
            .await
        );
        let bodies = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let body: serde_json::Value =
            serde_json::from_str(bodies.last().expect("a registration was sent")).expect("json");
        assert!(
            body.get("pgwFqdn").is_none(),
            "epsInterworkingInd=NONE must not register a pgwFqdn, got {body}"
        );

        // Configured-but-not-interworking and interworking-but-not-configured are
        // different: with no FQDN the member is OMITTED rather than synthesised, because
        // TS 23.003 §19.4.2.8 leaves the leaf label under operator control and a made-up
        // name would resolve to nothing.
        std::env::remove_var("SMF_PGW_FQDN");
        seen.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert!(
            register_as_serving_smf(
                supi,
                7,
                "internet",
                1,
                None,
                Some(("001", "01")),
                EpsInterworkingInd::WithN26,
                None
            )
            .await
        );
        let bodies = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let body: serde_json::Value =
            serde_json::from_str(bodies.last().expect("a registration was sent")).expect("json");
        assert!(
            body.get("pgwFqdn").is_none(),
            "with SMF_PGW_FQDN unset no FQDN is invented, got {body}"
        );

        set_for_test(false);
        std::env::remove_var("UDM_SBI_ADDR");
        std::env::remove_var("UDM_SBI_PORT");
        udm.stop().await.expect("stop");
    }
}
