//! The requests between a distributed and the primary NSACF of a slice (#3008, TS 29.536
//! §5.2.2.2.3 and §5.2.2.4.3). The shares are in [`crate::shares`].

use std::collections::{HashMap, HashSet};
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

use crate::moved::Ue;
use crate::reclaim;
use crate::shares::{Answer, Counted, Role};
use crate::{
    attach_oauth2, spawn_eac_notifications, spawn_event_reports, with_nsacf_context,
    AdmissionResult, ReleaseOutcome, SNssai,
};

/// How long a UE or session waits for the primary NSACF, and how long one request to it takes.
pub const PATIENCE: Duration = Duration::from_secs(1);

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

/// The last request for a slice.
#[derive(Default)]
struct Asked {
    last: Option<Ended>,
}

#[derive(Clone, Copy)]
struct Ended {
    started: Instant,
    ended: Instant,
    /// Whether the primary NSACF gave more. `None`: it did not help.
    more: Option<bool>,
}

impl Ended {
    /// What it says for one that wants more since `asked_at`. A request without an answer had a
    /// part of its time only for one that came later: that one asks for itself.
    fn result_for(&self, asked_at: Instant) -> Option<bool> {
        match self.more {
            Some(more) if self.ended >= asked_at => Some(more),
            None if self.started >= asked_at => Some(false),
            _ => None,
        }
    }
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
    pub until: Option<Instant>,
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
            let until = *self.until.get_or_insert(asked_at + PATIENCE);
            let held = with_nsacf_context(|c| c.held_share(s_nssai, counted)).flatten();
            let Some((slice, _)) = held else {
                if reclaim::free(s_nssai, counted, None, until).await {
                    continue;
                }
                return outcome;
            };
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
    if let Some(more) = asked.last.and_then(|last| last.result_for(asked_at)) {
        return more;
    }
    // On its own: it goes on for those that wait when the consumer of this UE has gone.
    let request = tokio::spawn(async move {
        let started = Instant::now();
        let answer = ask(&slice, counted, info).await;
        note(&slice, counted, &answer, "The limit counts as reached");
        let more = answer.ok();
        asked.last = Some(Ended {
            started,
            ended: Instant::now(),
            more,
        });
        more == Some(true)
    });
    matches!(tokio::time::timeout_at(until, request).await, Ok(Ok(true)))
}

/// Ask the primary NSACF for a higher limit. `Ok(false)` when it has none to give.
async fn ask(slice: &SNssai, counted: Counted, info: Value) -> Result<bool, Failure> {
    // Not as `MOVED`: the primary NSACF may then keep the UE itself, without a higher limit.
    match request(slice, counted, "INCREASE", info, own_id()).await? {
        Answered::Share { higher } => Ok(higher),
        Answered::NothingLeft => Ok(false),
        Answered::Done => {
            let why = "no limit in the answer".to_string();
            Err(Failure::new(Kind::Refused, why))
        }
    }
}

/// What the primary NSACF did.
pub enum Answered {
    /// It gave a limit, which is in force now.
    Share {
        higher: bool,
    },
    /// It did what was asked for the UE.
    Done,
    NothingLeft,
}

/// Why a request did not do what it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// It was not sent, or not taken: 429 and the like.
    NotTaken,
    /// No answer, or a 5xx: it may have done what was asked.
    Unknown,
    /// The address is not that of the primary NSACF of the slice.
    NotPrimary,
    /// 401 or 403: it takes no request of this NSACF.
    NotAuthorized,
    /// It takes other requests, but not this one, also not later.
    Refused,
}

impl Kind {
    fn of(status: u16, cause: &str) -> Self {
        match status {
            _ if cause == "SLICE_NOT_FOUND" => Self::NotPrimary,
            // The path is fixed, so this is no NSACF.
            404 => Self::NotPrimary,
            401 | 403 => Self::NotAuthorized,
            408 | 429 => Self::NotTaken,
            400..=499 => Self::Refused,
            500.. => Self::Unknown,
            _ => Self::NotTaken,
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    pub kind: Kind,
    pub why: String,
}

impl Failure {
    fn new(kind: Kind, why: String) -> Self {
        Self { kind, why }
    }
}

/// Log how a request ended: once when the primary NSACF does not help any more, and once when
/// it does again. A client that led to no primary NSACF is not used again. That one request is
/// refused says nothing about the others: it is logged at most once a minute.
pub fn note<T>(slice: &SNssai, counted: Counted, ended: &Result<T, Failure>, then: &str) {
    #[derive(Default)]
    struct Noted {
        failing: HashSet<(SNssai, Counted)>,
        refused: HashMap<(SNssai, Counted), Instant>,
    }
    const QUIET: Duration = Duration::from_secs(60);
    static NOTED: LazyLock<StdMutex<Noted>> = LazyLock::new(StdMutex::default);
    let mut noted = NOTED.lock().unwrap_or_else(|e| e.into_inner());
    let key = (slice.clone(), counted);
    let slice_key = slice.to_key();
    let level = |first: bool| match first {
        true => log::Level::Warn,
        false => log::Level::Debug,
    };
    match ended {
        Err(Failure {
            kind: Kind::Refused,
            why,
        }) => {
            let now = Instant::now();
            let last = noted.refused.get(&key);
            let first = last.is_none_or(|last| now.duration_since(*last) >= QUIET);
            if first {
                noted.refused.insert(key, now);
            }
            log::log!(
                level(first),
                "The primary NSACF for S-NSSAI[{slice_key}] refused a request: {why}. {then}"
            );
        }
        Err(Failure { kind, why }) => {
            if *kind != Kind::NotAuthorized {
                let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
                found.remove(slice);
            }
            log::log!(
                level(noted.failing.insert(key)),
                "No help from the primary NSACF for S-NSSAI[{slice_key}]: {why}. {then}"
            );
        }
        Ok(_) if noted.failing.remove(&key) => {
            log::info!("The primary NSACF for S-NSSAI[{slice_key}] answers again");
        }
        Ok(_) => {}
    }
}

/// The operation for a UE that had the slice in another area: an INCREASE with `ueRegInd`
/// (TS 29.536 Table 6.1.6.2.5-1).
pub const MOVED: &str = "INCREASE of a UE that moved";

/// One operation at the primary NSACF, for the UE or session of `info`: a flag of TS 29.536
/// §6.1.6.3.3, or [`MOVED`]. `nf_id` is the NF that
/// has it. A limit in the answer is put in force.
pub async fn request(
    slice: &SNssai,
    counted: Counted,
    flag: &str,
    mut info: Value,
    nf_id: &str,
) -> Result<Answered, Failure> {
    // Not before it is the turn of this request: the one before may have changed it.
    let held = with_nsacf_context(|c| c.held(slice, counted)).flatten();
    let Some(held) = held else {
        return Ok(Answered::NothingLeft);
    };
    let (resource, infos, admissions, number) = counted.names();
    // An NSACF that is not the primary one knows by the limit that it is asked as one.
    let mut operation = json!({ "updateFlag": flag, "snssai": slice.to_json(), HELD: held.limit });
    if flag == MOVED {
        operation["updateFlag"] = json!("INCREASE");
        operation["ueRegInd"] = json!(true);
    }
    info["acuOperationList"] = json!([operation]);
    let mut body = json!({
        infos: [info],
        "nfId": nf_id,
        "supportedFeatures": HNSAC,
    });
    if let Some([area]) = SETTINGS.get().map(|s| s.areas.as_slice()) {
        body["nsacServiceArea"] = json!(area);
    }
    let post = async {
        let client = client_of(slice).await;
        let client = client.map_err(|why| Failure::new(Kind::NotTaken, why))?;
        client
            .post_json(&format!("/nnsacf-nsac/v1/slices/{resource}"), &body)
            .await
            .map_err(|e| Failure::new(Kind::Unknown, e.to_string()))
    };
    let response = tokio::time::timeout(PATIENCE, post).await;
    let late = |_| {
        let why = format!("no answer in {PATIENCE:?}");
        Err(Failure::new(Kind::Unknown, why))
    };
    let response = response.unwrap_or_else(late)?;
    let answer = response.http.content.as_deref().unwrap_or_default();
    let answer: Value = serde_json::from_str(answer).unwrap_or_default();
    let status = response.status;
    if status == 403 && answer["cause"] == "ALL_SLICE_FAILED" {
        let slice = slice.to_key();
        log::debug!("The primary NSACF has no more of S-NSSAI[{slice}]");
        return Ok(Answered::NothingLeft);
    }
    if !matches!(status, 200 | 204) {
        let cause = answer["cause"].as_str().unwrap_or("no cause");
        let slice = slice.to_key();
        let kind = Kind::of(status, cause);
        let why = match kind {
            Kind::NotPrimary => {
                format!("the NSACF that was asked is not the primary NSACF of S-NSSAI[{slice}]")
            }
            _ => format!("status {status}, {cause}"),
        };
        return Err(Failure::new(kind, why));
    }
    let share = answer[admissions].as_array().and_then(|all| {
        let of_slice = |a: &&Value| SNssai::from_json(&a["snssai"]).as_ref() == Some(slice);
        all.iter().find(of_slice)?[number].as_u64()
    });
    let Some(share) = share else {
        if answer.get("acuFailureList").is_some() {
            return Ok(Answered::NothingLeft);
        }
        return Ok(Answered::Done);
    };
    let taken = with_nsacf_context(|c| c.take_share(slice, counted, held, share)).flatten();
    if let Some(eac) = taken {
        if let Some(eac) = eac {
            spawn_eac_notifications(eac);
        }
        spawn_event_reports(slice);
        let (slice, was) = (slice.to_key(), held.limit);
        log::info!("The share of S-NSSAI[{slice}] for {counted:?} is {share} now, was {was}");
    }
    Ok(Answered::Share {
        higher: share > held.limit,
    })
}

pub fn own_id() -> &'static str {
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
    let client = client_to(&host, port);
    let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
    found.insert(slice.clone(), (now + validity, Arc::clone(&client)));
    Ok(client)
}

/// A client for another NSACF.
pub fn client_to(host: &str, port: u16) -> Arc<SbiClient> {
    let config = nextgcore_sbi::security::sbi_peer_client_config(host, port)
        .with_connect_timeout(PATIENCE)
        .with_request_timeout(PATIENCE);
    // The User-Agent tells the other one that an NSACF asks.
    let client = SbiClient::new(config).with_client_identity(NfType::Nsacf, own_id());
    Arc::new(attach_oauth2(client, NfType::Nsacf))
}

/// Ask the NRF for the primary NSACF of `slice` (TS 23.501 §6.3.22).
async fn discover(slice: &SNssai) -> Result<((String, u16), Duration), String> {
    let snssais = json!([slice.to_json()]).to_string();
    let wanted = [("snssais", snssais.as_str()), ("nsac-sai", ENTIRE_PLMN)];
    let found = search(&wanted).await;
    let (result, validity) = found.map_err(|why| format!("no primary_uri is set, and {why}"))?;
    let endpoint = primary_in(&result, slice, own_id());
    let endpoint = endpoint.ok_or("the NRF names none")?;
    Ok((endpoint, validity))
}

/// The NSACFs that the NRF has for `wanted`, as a `SearchResult`, and how long it is valid.
pub async fn search(wanted: &[(&str, &str)]) -> Result<(Value, Duration), String> {
    let nrf = global_context().get_nrf_uri().await;
    let nrf = nrf.ok_or("no NRF is configured")?;
    let config = nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(&nrf);
    let config = config.ok_or("the URI of the NRF is not valid")?;
    let client = SbiClient::new(
        config
            .with_connect_timeout(PATIENCE)
            .with_request_timeout(PATIENCE),
    );
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let types = [("target-nf-type", "NSACF"), ("requester-nf-type", "NSACF")];
    for (name, value) in types.iter().chain(wanted) {
        request.http.set_param(*name, *value);
    }
    let answer = client.send_request(request).await;
    let answer = answer.map_err(|e| format!("NRF: {e}"))?;
    if answer.status != 200 {
        return Err(format!("the NRF names none, status {}", answer.status));
    }
    let result = answer.http.content.as_deref().unwrap_or_default();
    let result: Value = serde_json::from_str(result).unwrap_or_default();
    let validity = result["validityPeriod"].as_u64();
    let validity = validity.map_or(VALIDITY, Duration::from_secs);
    Ok((result, validity.min(MAX_VALIDITY)))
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
        endpoint_of(profile, SERVICE)
    })
}

/// Host and port of a service in the profile of an NSACF.
pub fn endpoint_of(profile: &Value, service: &str) -> Option<(String, u16)> {
    let services = nextgcore_sbi::service_list::services_of(profile);
    let service = services.into_iter().find(|s| s["serviceName"] == service);
    let host = nextgcore_sbi::nf_addressing::service_host(profile, service)?;
    let port = nextgcore_sbi::nf_addressing::service_port(service);
    Some((host, port.unwrap_or(7813)))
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
    /// How long it waits for shares that come back.
    until: Instant,
}

impl Requested {
    /// `None` when `request` is not from an NSACF, or this one has no part in a hierarchy: the UEs
    /// of the request are then counted here. Not so when it `names_a_limit`, and so asks for a
    /// share: then it learns that this is not the primary NSACF. The 403 when the NSACF is not a verified one.
    pub async fn by(
        request: &SbiRequest,
        counted: Counted,
        nf_id: Option<&str>,
        names_a_limit: bool,
    ) -> Result<Option<Self>, Box<SbiResponse>> {
        // `<NF type>-<ID>` (TS 29.500 §5.2.2.2).
        let agent = request
            .http
            .get_header(nextgcore_sbi::constants::header::USER_AGENT);
        let mut agent = agent.into_iter().flat_map(|a| a.splitn(2, ['-', '/', ' ']));
        let is_nsacf = agent
            .next()
            .is_some_and(|nf_type| nf_type.eq_ignore_ascii_case("NSACF"));
        if !is_nsacf || !(names_a_limit || in_a_hierarchy()) {
            return Ok(None);
        }
        let named = agent.next().and_then(|id| id.split(['/', ' ']).next());
        let named = named.filter(|id| !id.is_empty()).map(String::from);
        const OPERATION: &str = "share of a slice (TS 29.536 §5.2.2.2.3: a distributed NSACF only)";
        let refused = owner_binding::nf_type_refusal(request, NfType::Nsacf, OPERATION).await;
        if let Some(refused) = refused {
            return Err(Box::new(refused));
        }
        // `nfId` can be that of the AMF, whose request it passes on.
        let verified = owner_binding::owner_for_new_resource(request, OPERATION)?;
        let Some(asker) = verified.or(named).or_else(|| nf_id.map(String::from)) else {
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
            until: Instant::now() + reclaim::PATIENCE,
        }))
    }

    /// The INCREASE of a UE: a higher limit for the asker, and no entry for the UE. One that
    /// was registered in another area gets an entry when no higher limit is possible, or when
    /// it is counted here already (TS 23.502 §4.2.11.2a step 6).
    pub async fn increase_for(
        &mut self,
        s_nssai: &SNssai,
        held: Option<&Value>,
        ue: Ue<'_>,
    ) -> Result<(), crate::AcuFailureReason> {
        let is_primary = with_nsacf_context(|c| c.is_primary(s_nssai)) == Some(true);
        if !ue.registered || !is_primary {
            return self.increase(s_nssai, held).await;
        }
        let counted = with_nsacf_context(|c| c.ue_accesses(s_nssai, ue.supi));
        if counted.is_none_or(|a| a.is_empty()) && self.increase(s_nssai, held).await.is_ok() {
            return Ok(());
        }
        let admitted = with_nsacf_context(|c| c.admit_ue(s_nssai, ue.nf_id, ue.supi, ue.accesses));
        match admitted.unwrap_or((AdmissionResult::RejectedSliceNotAvailable, None)) {
            (AdmissionResult::Admitted, eac) => {
                if let Some(eac) = eac {
                    spawn_eac_notifications(eac);
                }
                spawn_event_reports(s_nssai);
                Ok(())
            }
            (rejected, _) => Err(crate::rejection_reason(rejected, false)),
        }
    }

    /// The DECREASE of a UE that has no entry at the asker. Only the entry of `nf_id` goes: a
    /// late request must not end a newer entry, which another NF made.
    pub fn release(&self, s_nssai: &SNssai, ue: Ue<'_>) -> ReleaseOutcome {
        let release = |c: &crate::NsacfContext| match c.is_primary(s_nssai) {
            true => c.release_ue_of(s_nssai, ue.nf_id, ue.supi, ue.accesses),
            false => ReleaseOutcome::SliceNotFound,
        };
        with_nsacf_context(release).unwrap_or(ReleaseOutcome::SliceNotFound)
    }

    /// Raise the limit of the asker for `s_nssai`; else why not. When nothing is left, others
    /// give back what they do not use.
    pub async fn increase(
        &mut self,
        s_nssai: &SNssai,
        held: Option<&Value>,
    ) -> Result<(), crate::AcuFailureReason> {
        use crate::AcuFailureReason::{ExceedMaxPduNum, ExceedMaxUeNum, SliceNotFound};
        let held = held.and_then(Value::as_u64);
        let (asker, counted) = (self.asker.as_str(), self.counted);
        let give = || {
            let answer = with_nsacf_context(|c| c.give_share(s_nssai, counted, asker, held));
            answer.unwrap_or(Answer::NotPrimary)
        };
        let mut answer = give();
        if matches!(answer, Answer::NothingLeft)
            && reclaim::free(s_nssai, counted, Some(asker), self.until).await
        {
            answer = give();
        }
        match answer {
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
