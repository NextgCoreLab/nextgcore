//! The requests between a distributed and the primary NSACF of a slice (#3008, TS 29.536
//! §5.2.2.2.3 and §5.2.2.4.3). The shares are in [`crate::shares`].

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::shares::{Answer, Counted, Role};
use crate::{
    attach_oauth2, spawn_eac_notifications, spawn_event_reports, with_nsacf_context, SNssai,
};

/// How long a UE or session waits for the primary NSACF, and how long one request to it takes.
const PATIENCE: Duration = Duration::from_secs(1);

/// How long an NSACF that the NRF named is asked, unless the NRF says so.
const VALIDITY: Duration = Duration::from_secs(60);
const MAX_VALIDITY: Duration = Duration::from_secs(3600);

/// The feature `HNSAC` of Nnsacf_NSAC (TS 29.536 §6.1.8).
pub const HNSAC: &str = "1";

/// The reserved NSAC service area of a primary NSACF (TS 29.510 §6.2.3.2.3.1, `nsac-sai`).
pub const ENTIRE_PLMN: &str = "ENTIRE_PLMN";

/// The member of an `AcuOperationItem` with the limit that a distributed NSACF has now. It is
/// not of TS 29.536, which cannot say that an answer was lost: see `SliceQuota::give`.
const HELD: &str = "localMaxNumber";

impl Counted {
    /// The resource, the member with the UEs, that of an answer with the limits, and that with
    /// the number (TS 29.536 §6.1.6.2.2, .7, .3, .8, .11 and .12).
    fn names(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Ues => ("ues", "ueACRequestInfo", "ueAdmissionList", "maxNumUes"),
            Self::PduSessions => ("pdus", "pduACRequestInfo", "pduAdmissionList", "maxNumPdus"),
        }
    }
}

/// `nsacf.nsac_service_areas` and the `primary_uri` of the slices.
#[derive(Debug, Default)]
pub struct Settings {
    pub areas: Vec<String>,
    pub primaries: HashMap<SNssai, (String, u16)>,
}

pub static SETTINGS: OnceLock<Settings> = OnceLock::new();

// ------------------------------------------------------------------------------------------
// Distributed
// ------------------------------------------------------------------------------------------

/// How the last request for a slice ended.
#[derive(Default)]
struct Asked {
    last: Option<(Instant, bool)>,
    /// The primary NSACF did not answer, and why is logged.
    failing: bool,
}

/// One request at a time for each slice and count: those that wait meanwhile use its result.
static ASKED: LazyLock<StdMutex<HashMap<(SNssai, Counted), Arc<Mutex<Asked>>>>> =
    LazyLock::new(StdMutex::default);

/// A primary NSACF from the NRF, until when it is asked, and its client.
static FOUND: LazyLock<StdMutex<HashMap<SNssai, (Instant, Arc<SbiClient>)>>> =
    LazyLock::new(StdMutex::default);

/// The request of a consumer, which waits for the primary NSACF no longer than [`PATIENCE`]
/// for all its UEs and slices together.
#[derive(Default)]
pub struct Waiting {
    until: Option<Instant>,
}

impl Waiting {
    /// The outcome of `admit`. When the limit of a distributed NSACF is reached, as `full` says,
    /// it asks the primary for more and admits again. `info` is the element of the request with
    /// the UE.
    pub async fn admit<T>(
        &mut self,
        s_nssai: &SNssai,
        counted: Counted,
        info: impl Fn() -> Value,
        admit: impl Fn() -> T,
        full: impl Fn(&T) -> bool,
    ) -> T {
        loop {
            let asked_at = Instant::now();
            let outcome = admit();
            if !full(&outcome) {
                return outcome;
            }
            let held = with_nsacf_context(|c| c.held_share(s_nssai, counted)).flatten();
            let Some((slice, _)) = held else {
                return outcome;
            };
            let until = *self.until.get_or_insert(asked_at + PATIENCE);
            if !more(slice, counted, info(), asked_at, until).await {
                return outcome;
            }
        }
    }
}

/// Whether the primary NSACF gave more for `slice` after `asked_at`.
async fn more(
    slice: SNssai,
    counted: Counted,
    info: Value,
    asked_at: Instant,
    until: Instant,
) -> bool {
    let asked = {
        let mut all = ASKED.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(all.entry((slice.clone(), counted)).or_default())
    };
    let Ok(mut asked) = tokio::time::timeout_at(until, asked.lock_owned()).await else {
        return false;
    };
    if let Some((_, more)) = asked.last.filter(|(ended, _)| *ended >= asked_at) {
        return more;
    }
    // On its own: it goes on for those that wait when the consumer of this UE has gone.
    let request = tokio::spawn(async move {
        let answer = tokio::time::timeout(PATIENCE, ask(&slice, counted, info)).await;
        let answer = answer.unwrap_or_else(|_| Err(format!("no answer in {PATIENCE:?}")));
        if let Err(why) = &answer {
            FOUND
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&slice);
            let level = match asked.failing {
                true => log::Level::Debug,
                false => log::Level::Warn,
            };
            log::log!(
                level,
                "No answer of the primary NSACF for S-NSSAI[{}], the limit counts as reached: \
                 {why}",
                slice.to_key()
            );
        } else if asked.failing {
            log::info!(
                "The primary NSACF for S-NSSAI[{}] answers again",
                slice.to_key()
            );
        }
        asked.failing = answer.is_err();
        let more = answer.unwrap_or(false);
        asked.last = Some((Instant::now(), more));
        more
    });
    matches!(tokio::time::timeout_at(until, request).await, Ok(Ok(true)))
}

/// Ask the primary NSACF for a higher limit and put it in force. `Ok(false)` when it has none
/// to give.
async fn ask(slice: &SNssai, counted: Counted, mut info: Value) -> Result<bool, String> {
    // Not before it is the turn of this request: the one before may have changed it.
    let held = with_nsacf_context(|c| c.held_share(slice, counted)).flatten();
    let Some((_, held)) = held else {
        return Ok(false);
    };
    let (resource, infos, admissions, number) = counted.names();
    // With this indication the primary NSACF may keep the UE itself, without a higher limit.
    if let Some(info) = info.as_object_mut() {
        info.remove("ueRegInd");
    }
    info["acuOperationList"] =
        json!([{ "updateFlag": "INCREASE", "snssai": slice.to_json(), HELD: held }]);
    let mut body = json!({
        infos: [info],
        "nfId": own_id(),
        "supportedFeatures": HNSAC,
    });
    if let Some([area]) = SETTINGS.get().map(|s| s.areas.as_slice()) {
        body["nsacServiceArea"] = json!(area);
    }
    let client = client_of(slice).await?;
    let response = client
        .post_json(&format!("/nnsacf-nsac/v1/slices/{resource}"), &body)
        .await
        .map_err(|e| e.to_string())?;
    let answer = response.http.content.as_deref().unwrap_or_default();
    let answer: Value = serde_json::from_str(answer).unwrap_or_default();
    if response.status == 403 && answer["cause"] == "ALL_SLICE_FAILED" {
        log::debug!(
            "The primary NSACF has no more of S-NSSAI[{}]",
            slice.to_key()
        );
        return Ok(false);
    }
    let share = answer[admissions].as_array().and_then(|all| {
        let of_slice = |a: &&Value| SNssai::from_json(&a["snssai"]).as_ref() == Some(slice);
        all.iter().find(of_slice)?[number].as_u64()
    });
    let Some(share) = share.filter(|_| response.status == 200) else {
        let cause = answer["cause"].as_str().unwrap_or("no limit in the answer");
        return Err(format!("status {}, {cause}", response.status));
    };
    let eac = with_nsacf_context(|c| c.take_share(slice, counted, share)).flatten();
    if let Some(eac) = eac {
        spawn_eac_notifications(eac);
    }
    spawn_event_reports(slice);
    log::info!(
        "The share of S-NSSAI[{}] for {counted:?} is {share} now, was {held}",
        slice.to_key()
    );
    Ok(share > held)
}

fn own_id() -> &'static str {
    nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Nsacf)
}

/// The client for the primary NSACF of `slice`: the configured one, else from the NRF.
async fn client_of(slice: &SNssai) -> Result<Arc<SbiClient>, String> {
    let now = Instant::now();
    let kept = {
        let found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
        found.get(slice).filter(|(until, _)| *until > now).cloned()
    };
    if let Some((_, client)) = kept {
        return Ok(client);
    }
    let configured = SETTINGS.get().and_then(|s| s.primaries.get(slice));
    let ((host, port), validity) = match configured {
        Some(endpoint) => (endpoint.clone(), MAX_VALIDITY),
        None => discover(slice).await?,
    };
    let config = nextgcore_sbi::security::sbi_peer_client_config(&host, port)
        .with_connect_timeout(PATIENCE)
        .with_request_timeout(PATIENCE);
    // The User-Agent tells the primary NSACF that an NSACF asks.
    let client = SbiClient::new(config).with_client_identity(NfType::Nsacf, own_id());
    let client = Arc::new(attach_oauth2(client, NfType::Nsacf));
    let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
    found.insert(slice.clone(), (now + validity, Arc::clone(&client)));
    Ok(client)
}

/// Ask the NRF for the primary NSACF of `slice` (TS 23.501 §6.3.22).
async fn discover(slice: &SNssai) -> Result<((String, u16), Duration), String> {
    let nrf = global_context().get_nrf_uri().await;
    let nrf = nrf.ok_or("neither primary_uri nor an NRF is configured")?;
    let config = nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(&nrf);
    let config = config.ok_or("the URI of the NRF is not valid")?;
    let client = SbiClient::new(
        config
            .with_connect_timeout(PATIENCE)
            .with_request_timeout(PATIENCE),
    );
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let snssais = json!([slice.to_json()]).to_string();
    for (name, value) in [
        ("target-nf-type", "NSACF"),
        ("requester-nf-type", "NSACF"),
        ("snssais", snssais.as_str()),
        ("nsac-sai", ENTIRE_PLMN),
    ] {
        request.http.set_param(name, value);
    }
    let answer = client.send_request(request).await;
    let answer = answer.map_err(|e| format!("NRF: {e}"))?;
    let result = answer.http.content.as_deref().unwrap_or_default();
    let result: Value = serde_json::from_str(result).unwrap_or_default();
    let endpoint = primary_in(&result, slice, own_id());
    let endpoint =
        endpoint.ok_or_else(|| format!("the NRF names none, status {}", answer.status))?;
    let validity = result["validityPeriod"].as_u64();
    let validity = validity.map_or(VALIDITY, Duration::from_secs);
    Ok((endpoint, validity.min(MAX_VALIDITY)))
}

/// The primary NSACF of `slice` in a `SearchResult`, other than `own_id`. The profile has to say
/// so: an NRF that does not know `nsac-sai` answers with every NSACF.
fn primary_in(result: &Value, slice: &SNssai, own_id: &str) -> Option<(String, u16)> {
    const SERVICE: &str = "nnsacf-nsac";
    let profiles = result["nfInstances"].as_array()?;
    let ordered = nextgcore_sbi::selection::order_profiles(
        profiles,
        SERVICE,
        nextgcore_sbi::selection::Among::Fixed,
    );
    ordered.into_iter().find_map(|profile| {
        let id = profile["nfInstanceId"].as_str().unwrap_or_default();
        if owner_binding::same_nf_instance_id(id, own_id) || !is_primary_of(profile, slice) {
            return None;
        }
        let services = nextgcore_sbi::service_list::services_of(profile);
        let service = services.into_iter().find(|s| s["serviceName"] == SERVICE);
        let host = nextgcore_sbi::nf_addressing::service_host(profile, service)?;
        let port = nextgcore_sbi::nf_addressing::service_port(service);
        Some((host, port.unwrap_or(7813)))
    })
}

/// Whether the profile names `slice` in a `snssaiListForEntirePlmn` (TS 29.510 §6.1.6.2.81).
fn is_primary_of(profile: &Value, slice: &SNssai) -> bool {
    let listed = profile["nsacfInfoList"].as_object();
    let infos = listed.into_iter().flat_map(|all| all.values());
    let slices = infos
        .chain(profile.get("nsacfInfo"))
        .filter_map(|info| info["snssaiListForEntirePlmn"].as_array())
        .flatten();
    let sd_of = |v: &Value| u32::from_str_radix(v.as_str()?, 16).ok();
    let covers = |ext: &Value| {
        let in_range = |range: &Value| {
            let (from, to) = (sd_of(&range["start"]), sd_of(&range["end"]));
            matches!((from, slice.sd, to), (Some(from), Some(sd), Some(to)) if (from..=to).contains(&sd))
        };
        ext["sst"].as_u64() == Some(u64::from(slice.sst))
            && (ext["wildcardSd"] == true
                || sd_of(&ext["sd"]) == slice.sd
                || ext["sdRanges"]
                    .as_array()
                    .is_some_and(|all| all.iter().any(in_range)))
    };
    slices.into_iter().any(covers)
}

// ------------------------------------------------------------------------------------------
// Primary
// ------------------------------------------------------------------------------------------

/// The requests of a distributed NSACF for higher limits, and what it gets.
pub struct Requested {
    /// The NF instance ID of the distributed NSACF.
    asker: String,
    counted: Counted,
    admissions: Vec<Value>,
}

impl Requested {
    /// `None` when `request` is not from an NSACF, or this one has no part in a hierarchy: the UEs
    /// of the request are then counted here. The 403 when the NSACF is not a verified one.
    pub async fn by(
        request: &SbiRequest,
        counted: Counted,
        nf_id: Option<&str>,
    ) -> Result<Option<Self>, Box<SbiResponse>> {
        // `<NF type>-<ID>` (TS 29.500 §5.2.2.2).
        let agent = request
            .http
            .get_header(nextgcore_sbi::constants::header::USER_AGENT);
        let agent = agent.and_then(|agent| agent.split(['-', '/', ' ']).next());
        let is_nsacf = agent.is_some_and(|nf_type| nf_type.eq_ignore_ascii_case("NSACF"));
        if !is_nsacf || !in_a_hierarchy() {
            return Ok(None);
        }
        const OPERATION: &str = "share of a slice (TS 29.536 §5.2.2.2.3: a distributed NSACF only)";
        let refused = owner_binding::nf_type_refusal(request, NfType::Nsacf, OPERATION).await;
        if let Some(refused) = refused {
            return Err(Box::new(refused));
        }
        // The verified ID. `nfId` can be that of the AMF, whose request it passes on.
        let verified = owner_binding::owner_for_new_resource(request, OPERATION)?;
        let Some(asker) = verified.or_else(|| nf_id.map(String::from)) else {
            return Err(Box::new(crate::problem_details(
                400,
                "Bad Request",
                "Missing attribute: nfId",
                Some("MANDATORY_IE_MISSING"),
            )));
        };
        Ok(Some(Self {
            asker,
            counted,
            admissions: Vec::new(),
        }))
    }

    /// Raise the limit of the asker for `s_nssai`; else why not. No entry is made for the UE
    /// (TS 23.502 §4.2.11.2a step 6).
    pub fn increase(
        &mut self,
        s_nssai: &SNssai,
        held: Option<&Value>,
    ) -> Result<(), crate::AcuFailureReason> {
        use crate::AcuFailureReason::{ExceedMaxPduNum, ExceedMaxUeNum, SliceNotFound};
        let held = held.and_then(Value::as_u64);
        let (asker, counted) = (&self.asker, self.counted);
        let answer = with_nsacf_context(|c| c.give_share(s_nssai, counted, asker, held));
        match answer.unwrap_or(Answer::NotPrimary) {
            Answer::Share(share, eac) => {
                if let Some(eac) = eac {
                    spawn_eac_notifications(eac);
                }
                log::info!(
                    "NSACF {asker} has {share} of S-NSSAI[{}] for {counted:?} now",
                    s_nssai.to_key()
                );
                let number = counted.names().3;
                let admission = json!({ "snssai": s_nssai.to_json(), number: share });
                self.admissions.push(admission);
                Ok(())
            }
            Answer::NothingLeft if counted == Counted::Ues => Err(ExceedMaxUeNum),
            Answer::NothingLeft => Err(ExceedMaxPduNum),
            Answer::NotPrimary => Err(SliceNotFound),
        }
    }

    /// Add the limits to `response`. They are in the state file first: after a restart they
    /// would be given to another one otherwise.
    pub async fn answer(self, response: SbiResponse) -> SbiResponse {
        if self.admissions.is_empty() {
            return response;
        }
        let save = || with_nsacf_context(|c| c.save_state()).unwrap_or(false);
        if !tokio::task::spawn_blocking(save).await.unwrap_or(false) {
            return crate::problem_details(
                500,
                "Internal Server Error",
                "The state file cannot be written",
                Some("SYSTEM_FAILURE"),
            );
        }
        let body = response.http.content.as_deref().unwrap_or("{}");
        let mut body: Value = serde_json::from_str(body).unwrap_or_default();
        body["supportedFeatures"] = json!(HNSAC);
        body[self.counted.names().2] = json!(self.admissions);
        SbiResponse::with_status(200)
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(500))
    }
}

/// Whether this NSACF is the primary or a distributed one of a slice.
pub fn in_a_hierarchy() -> bool {
    with_nsacf_context(|c| !c.hierarchy().is_empty()).unwrap_or(false)
}

/// The features of Nnsacf_NSAC that this NSACF supports.
pub fn supported_features() -> &'static str {
    if in_a_hierarchy() {
        HNSAC
    } else {
        crate::SUPPORTED_FEATURES
    }
}

/// Add what the NRF has to know of the slices, for an NSACF with a role or with service areas
/// (TS 29.510 §6.1.6.2.81). The profile of any other one stays as it is.
pub fn complete_profile(profile: &mut Value, slices: &[(SNssai, Role)], areas: &[String]) {
    if slices.is_empty() && areas.is_empty() {
        return;
    }
    // An S-NSSAI without an SD stands for all those of its SST here.
    let list = |of: &dyn Fn(Role) -> bool| -> Vec<Value> {
        let slices = slices.iter().filter(|(_, role)| of(*role));
        let ext = |(slice, _): &(SNssai, Role)| {
            let any_sd = json!({ "sst": slice.sst, "wildcardSd": true });
            let any_sd = slice.sd.is_none().then_some(any_sd);
            std::iter::once(slice.to_json()).chain(any_sd)
        };
        slices.flat_map(ext).collect()
    };
    let mut info = json!({
        "nsacfCapability": { "supportUeSAC": true, "supportPduSAC": true },
    });
    let primary = list(&|role| role == Role::Primary);
    let all = list(&|_| true);
    if !areas.is_empty() {
        info["nsacSaiList"] = json!(areas);
    } else if primary.len() == all.len() {
        info["nsacSaiList"] = json!([ENTIRE_PLMN]);
    }
    if !primary.is_empty() {
        info["snssaiListForEntirePlmn"] = json!(primary);
    }
    if !all.is_empty() {
        profile["sNssais"] = json!(all);
        let nsac = SbiServiceType::NnsacfNsac.to_name();
        for service in profile["nfServices"].as_array_mut().into_iter().flatten() {
            if service["serviceName"] == nsac {
                service["supportedFeatures"] = json!(HNSAC);
            }
        }
    }
    profile["nsacfInfo"] = info;
}

#[cfg(test)]
#[path = "tests/primary.rs"]
mod tests;
