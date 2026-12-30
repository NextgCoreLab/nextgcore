//! The NSACF of an NF that belongs to an NSAC service area (#3008, TS 29.536 §4.1A).
//!
//! The NRF is asked for the NSACFs of the slice with `nsac-sai` (TS 29.510 §6.2.3.2.3.1). One
//! that names the area goes before one that names none, and the primary or central NSACF of the
//! slice is the last choice. One that has only other areas is never taken: it would count in the
//! wrong one.
//!
//! What was found is kept, so that not every UE makes a search. So is that nothing was found.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::client::SbiClient;
use crate::context::search_result_validity;
use crate::error::SbiError;
use crate::message::SbiRequest;
use crate::nf_addressing::{service_host, service_port};
use crate::selection::{order_profiles, Among};
use crate::service_list::services_of;

/// The reserved `NsacSai` of an NSACF for the whole PLMN (TS 29.571 Table 5.2.2-1).
pub const ENTIRE_PLMN: &str = "ENTIRE_PLMN";

const SERVICE: &str = "nnsacf-nsac";
/// Of an NSACF that names none.
const DEFAULT_PORT: u16 = 7813;
/// The longest that a search takes.
const SEARCH_WAIT: Duration = Duration::from_secs(5);
/// Between two searches, also when the first has no answer or its NSACF does not answer.
#[cfg(not(test))]
const PAUSE: Duration = Duration::from_secs(5);
#[cfg(test)]
const PAUSE: Duration = Duration::from_millis(400);
/// How long the last choice, or that there is none, stays: a better one may register.
const LAST_CHOICE: Duration = Duration::from_secs(60);
/// How long an NSACF of the area stays.
const LONGEST: Duration = Duration::from_secs(3600);

/// For what an NSACF is wanted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Wanted {
    pub sst: u8,
    pub sd: Option<u32>,
    /// MCC and MNC of the serving PLMN.
    pub plmn: Option<(String, String)>,
    /// The NSAC service area of this NF.
    pub area: String,
}

impl Wanted {
    fn snssai(&self) -> Value {
        match self.sd {
            Some(sd) => json!({ "sst": self.sst, "sd": format!("{sd:06x}") }),
            None => json!({ "sst": self.sst }),
        }
    }
}

/// An NSACF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsacf {
    pub instance: String,
    pub host: String,
    pub port: u16,
}

/// How an NSACF serves the area, the best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Serves {
    /// It names it.
    Area,
    /// It names none.
    AnyArea,
    /// It is the primary or central NSACF.
    Plmn,
}

/// Whether `ext`, an `ExtSnssai` (TS 29.571 §5.4.5.1), has the S-NSSAI.
fn covers(ext: &Value, sst: u8, sd: Option<u32>) -> bool {
    let sd_of = |v: &Value| u32::from_str_radix(v.as_str()?, 16).ok();
    let in_range = |range: &Value| {
        let ends = (sd_of(&range["start"]), sd, sd_of(&range["end"]));
        matches!(ends, (Some(from), Some(sd), Some(to)) if (from..=to).contains(&sd))
    };
    ext["sst"].as_u64() == Some(u64::from(sst))
        && (ext["wildcardSd"] == true
            || sd_of(&ext["sd"]) == sd
            || ext["sdRanges"]
                .as_array()
                .is_some_and(|all| all.iter().any(in_range)))
}

/// The `NsacfInfo`s of an NF profile.
fn infos(profile: &Value) -> impl Iterator<Item = &Value> {
    let listed = profile["nsacfInfoList"].as_object();
    let listed = listed.into_iter().flat_map(|all| all.values());
    listed.chain(profile.get("nsacfInfo"))
}

/// Whether the profile names the S-NSSAI in a `snssaiListForEntirePlmn` (TS 29.510 §6.1.6.2.81).
pub fn is_primary_of(profile: &Value, sst: u8, sd: Option<u32>) -> bool {
    infos(profile)
        .filter_map(|info| info["snssaiListForEntirePlmn"].as_array())
        .flatten()
        .any(|ext| covers(ext, sst, sd))
}

/// Whether `json`, an NF profile or an NF service (TS 29.510 §6.1.6.2.2 and §6.1.6.2.3), serves
/// the slice in the PLMN. One without a list serves any slice.
fn serves_slice(json: &Value, wanted: &Wanted) -> bool {
    let has = |list: &Value| {
        let mut list = list.as_array().into_iter().flatten();
        list.any(|ext| covers(ext, wanted.sst, wanted.sd))
    };
    match (json["perPlmnSnssaiList"].as_array(), json.get("sNssais")) {
        (Some(plmns), _) => plmns.iter().any(|of| {
            let id = &of["plmnId"];
            let in_plmn = wanted.plmn.as_ref().is_none_or(|(mcc, mnc)| {
                id["mcc"].as_str() == Some(mcc) && id["mnc"].as_str() == Some(mnc)
            });
            in_plmn && has(&of["sNssaiList"])
        }),
        (None, Some(list)) => has(list),
        (None, None) => true,
    }
}

/// How the NSACF of `profile` serves the area. `None`: only others.
fn serves_area(profile: &Value, wanted: &Wanted) -> Option<Serves> {
    let areas = |info: &Value| info["nsacSaiList"].as_array().cloned();
    let one = |info: &Value| match areas(info) {
        Some(all) if all.iter().any(|a| *a == *wanted.area) => Some(Serves::Area),
        Some(all) if all.iter().any(|a| a == ENTIRE_PLMN) => Some(Serves::Plmn),
        Some(_) => None,
        None => Some(Serves::AnyArea),
    };
    let best = if infos(profile).next().is_none() {
        Some(Serves::AnyArea)
    } else {
        infos(profile).filter_map(one).min()
    };
    match best {
        Some(Serves::Area) => best,
        _ if is_primary_of(profile, wanted.sst, wanted.sd) => Some(Serves::Plmn),
        _ => best,
    }
}

/// The NSACF to take of `profiles`, and how it serves the area.
fn choose(profiles: &[Value], wanted: &Wanted) -> Option<(Nsacf, Serves)> {
    order_profiles(profiles, SERVICE, Among::Fixed)
        .into_iter()
        .filter_map(|profile| {
            let services = services_of(profile);
            let service = services.into_iter().find(|s| s["serviceName"] == SERVICE);
            if !serves_slice(profile, wanted) || service.is_some_and(|s| !serves_slice(s, wanted)) {
                return None;
            }
            let serves = serves_area(profile, wanted)?;
            let nsacf = Nsacf {
                instance: profile["nfInstanceId"].as_str().unwrap_or_default().into(),
                host: service_host(profile, service)?,
                port: service_port(service).unwrap_or(DEFAULT_PORT),
            };
            Some((nsacf, serves))
        })
        // The first of the best ones.
        .min_by_key(|(_, serves)| *serves)
}

/// One discovery with `nsac-sai=area`: the answer's profiles and how long it is valid.
async fn search(
    nrf: &SbiClient,
    requester: &str,
    wanted: &Wanted,
    area: &str,
) -> Result<(Vec<Value>, Duration), String> {
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let snssais = json!([wanted.snssai()]).to_string();
    for (name, value) in [
        ("target-nf-type", "NSACF"),
        ("requester-nf-type", requester),
        ("service-names", SERVICE),
        ("snssais", &snssais),
        ("nsac-sai", area),
    ] {
        request.http.set_param(name, value);
    }
    let answer = nrf.send_request(request).await;
    let answer = answer.map_err(|e| e.to_string())?;
    if answer.status != 200 {
        return Err(format!("status {}", answer.status));
    }
    let content = answer.http.content.as_deref().unwrap_or_default();
    let mut json: Value =
        serde_json::from_str(content).map_err(|_| "the answer is no JSON".to_string())?;
    let validity = search_result_validity(&json);
    match json["nfInstances"].take() {
        Value::Array(profiles) => Ok((profiles, validity)),
        _ => Err("the answer has no nfInstances".into()),
    }
}

/// The search for the area and, when that finds none, the one for the last choice.
async fn searches(
    nrf: &SbiClient,
    requester: &str,
    wanted: &Wanted,
) -> Result<(Option<(Nsacf, Serves)>, Duration), String> {
    let (profiles, validity) = search(nrf, requester, wanted, &wanted.area).await?;
    let found = choose(&profiles, wanted);
    if found.is_some() {
        return Ok((found, validity));
    }
    let (profiles, validity) = search(nrf, requester, wanted, ENTIRE_PLMN).await?;
    let last = choose(&profiles, wanted);
    Ok((last, validity))
}

/// What is known for one [`Wanted`] at one NRF.
struct Known {
    found: Option<(Nsacf, Serves)>,
    /// Whether a search has ended.
    searched: bool,
    /// No search before.
    until: Instant,
    /// When the last search started.
    asked: Instant,
    /// One search at a time.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Known {
    /// Whether the area is served in another way than before. An NSACF that goes to another
    /// address is no news.
    fn is_news(&self, found: &Option<(Nsacf, Serves)>) -> bool {
        let how = |found: &Option<(Nsacf, Serves)>| found.as_ref().map(|(_, how)| *how);
        !self.searched || how(&self.found) != how(found)
    }
}

type Key = (String, Wanted);

fn known() -> MutexGuard<'static, HashMap<Key, Known>> {
    static KNOWN: LazyLock<Mutex<HashMap<Key, Known>>> = LazyLock::new(Default::default);
    KNOWN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The NSACF that is known for `key`.
fn found_for(key: &Key) -> Option<Nsacf> {
    let all = known();
    let (nsacf, _) = all.get(key)?.found.as_ref()?;
    Some(nsacf.clone())
}

/// The NSACF for `wanted`, from the NRF at `nrf_uri`, whose client is `nrf`. `requester` is the
/// type of this NF. `None`: there is none for the area.
///
/// The caller waits no longer than `wait`. After that, and when the NRF does not answer, what it
/// said before stays. The search goes on, and its answer is there for the next caller.
pub async fn nsacf_for(
    nrf_uri: &str,
    nrf: &SbiClient,
    requester: &'static str,
    wanted: &Wanted,
    wait: Duration,
) -> Option<Nsacf> {
    let key = (nrf_uri.to_string(), wanted.clone());
    let turn = {
        let now = Instant::now();
        let mut all = known();
        let entry = all.entry(key.clone()).or_insert_with(|| Known {
            found: None,
            searched: false,
            until: now,
            asked: now,
            turn: Default::default(),
        });
        if entry.searched && now < entry.until {
            return entry.found.as_ref().map(|(nsacf, _)| nsacf.clone());
        }
        entry.turn.clone()
    };
    let searched = async {
        let turn = turn.lock_owned().await;
        {
            let now = Instant::now();
            let mut all = known();
            let entry = all.get_mut(&key)?;
            if now < entry.until {
                return None;
            }
            // Until the search ends the others go on with what is known.
            (entry.asked, entry.until) = (now, now + PAUSE);
        }
        let (nrf, key) = (nrf.clone(), key.clone());
        let search = tokio::spawn(async move {
            search_for(&nrf, requester, &key).await;
            drop(turn);
        });
        search.await.ok()
    };
    let _ = tokio::time::timeout(wait, searched).await;
    found_for(&key)
}

/// Search, and keep what is found.
async fn search_for(nrf: &SbiClient, requester: &str, key: &Key) {
    let wanted = &key.1;
    let answer = tokio::time::timeout(SEARCH_WAIT, searches(nrf, requester, wanted)).await;
    let answer = answer.unwrap_or_else(|_| Err("no answer in time".into()));
    let mut all = known();
    let Some(entry) = all.get_mut(key) else {
        return;
    };
    match answer {
        Ok((found, validity)) => {
            let longest = match &found {
                Some((_, Serves::Plmn)) | None => LAST_CHOICE,
                Some(_) => LONGEST,
            };
            entry.until = Instant::now() + validity.min(longest).max(PAUSE);
            if entry.is_news(&found) {
                tell(wanted, found.as_ref().map(|(_, how)| *how));
            }
            (entry.found, entry.searched) = (found, true);
        }
        Err(why) => log::warn!(
            "no answer from the NRF about the NSACF of NSAC service area {:?} for {}: {why}",
            wanted.area,
            wanted.snssai()
        ),
    }
}

/// Once for each change, not for each UE.
fn tell(wanted: &Wanted, serves: Option<Serves>) {
    let (area, slice) = (&wanted.area, wanted.snssai());
    match serves {
        None => log::warn!(
            "the NRF knows no NSACF for NSAC service area {area:?} and {slice}, and no primary \
             one: one that has only other areas is not taken"
        ),
        Some(Serves::Plmn) => log::warn!(
            "the NRF knows no NSACF for NSAC service area {area:?} and {slice}: the one for the \
             entire PLMN is taken"
        ),
        Some(_) => log::info!("there is an NSACF for NSAC service area {area:?} and {slice}"),
    }
}

/// A request to the NSACF at `host` and `port` failed with `error`: the NRF is asked again for
/// the next one, but not more often than every few seconds. Not when the request was not tried.
pub fn failed(host: &str, port: u16, error: &SbiError) {
    if !error.is_untried() {
        did_not_answer(host, port);
    }
}

/// As [`failed`], for an NSACF that has no answer of use.
pub fn did_not_answer(host: &str, port: u16) {
    for entry in known().values_mut() {
        let at = entry.found.as_ref();
        if at.is_some_and(|(nsacf, _)| nsacf.host == host && nsacf.port == port) {
            entry.until = entry.until.min(entry.asked + PAUSE);
        }
    }
}

/// The NRF tells that the NSACF `instance` has changed or is gone: it is asked again.
pub fn has_changed(instance: &str) {
    for entry in known().values_mut() {
        let at = entry.found.as_ref();
        if at.is_some_and(|(nsacf, _)| nsacf.instance.eq_ignore_ascii_case(instance)) {
            entry.until = Instant::now();
        }
    }
}

#[cfg(test)]
#[path = "nsacf_selection_tests.rs"]
mod tests;
