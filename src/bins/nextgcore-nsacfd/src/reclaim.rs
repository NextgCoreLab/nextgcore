//! A primary NSACF takes back shares that are not used, when another NSACF needs them (#3008,
//! TS 23.502 §4.2.11.6, TS 29.536 §5.2.2.5).
//!
//! The ledger is never below what a distributed NSACF can have. So a share is lowered there
//! first, then its entries are counted once more, and only then is the rest given to another.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::types::UriScheme;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::primary::{client_to, endpoint_of, own_id, search};
use crate::shares::{Counted, Given};
use crate::{spawn_eac_notifications, spawn_event_reports, with_nsacf_context, SNssai};

/// How long the request of a distributed NSACF waits for shares that come back. That NSACF
/// waits [`crate::primary::PATIENCE`] for its answer.
pub const PATIENCE: Duration = Duration::from_millis(700);

/// How long nobody is asked again when nothing came back: in a full network every UE that is
/// refused would ask all NSACFs.
const PAUSE: Duration = Duration::from_secs(5);

/// How long an NSACF that did not answer keeps its share without being asked.
const LEFT_ALONE: Duration = Duration::from_secs(30);

/// Scheme, host and port of this NSACF, as the NRF has them.
pub static OWN_URI: OnceLock<String> = OnceLock::new();

pub fn uri_of(scheme: UriScheme, host: &str, port: u16) -> String {
    match host.contains(':') && !host.starts_with('[') {
        true => format!("{scheme}://[{host}]:{port}"),
        false => format!("{scheme}://{host}:{port}"),
    }
}

/// When the last search for unused shares ended, and whether something came back.
type Last = Option<(Instant, bool)>;

/// One search at a time for each slice and count: those that wait meanwhile use its result.
static SEARCHES: LazyLock<StdMutex<HashMap<(SNssai, Counted), Arc<Mutex<Last>>>>> =
    LazyLock::new(StdMutex::default);

/// Until when an NSACF is left alone.
static SILENT: LazyLock<StdMutex<HashMap<String, Instant>>> = LazyLock::new(StdMutex::default);

/// The client for a service of an NSACF, and until when it is used.
type Clients = BTreeMap<(String, &'static str), (Instant, Arc<SbiClient>)>;

static CLIENTS: LazyLock<StdMutex<Clients>> = LazyLock::new(StdMutex::default);

/// Whether something of `s_nssai` came back from others than `asker`. False at once when this
/// is not the primary NSACF of the slice, or nobody else has a share.
pub async fn free(s_nssai: &SNssai, counted: Counted, asker: Option<&str>, until: Instant) -> bool {
    let asked_at = Instant::now();
    let plan = with_nsacf_context(|c| c.shares_to_lower(s_nssai, counted, asker)).flatten();
    let Some((slice, ..)) = plan else {
        return false;
    };
    if asked_at >= until {
        return false;
    }
    let last = {
        let mut all = SEARCHES.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(all.entry((slice, counted)).or_default())
    };
    let Ok(mut last) = tokio::time::timeout_at(until, last.lock_owned()).await else {
        return false;
    };
    match *last {
        Some((ended, freed)) if ended >= asked_at => return freed,
        Some((ended, false)) if ended.elapsed() < PAUSE => return false,
        _ => {}
    }
    // On its own: what it takes back late is there for the next request.
    let (s_nssai, asker) = (s_nssai.clone(), asker.map(String::from));
    let search = tokio::spawn(async move {
        let freed = take_back(&s_nssai, counted, asker.as_deref()).await;
        *last = Some((Instant::now(), freed));
        freed
    });
    matches!(tokio::time::timeout_at(until, search).await, Ok(Ok(true)))
}

/// What each NSACF gives back of its `unused` numbers, in the same order, so that `needed` come
/// together if possible. Half of them stay with it, for its next UEs, and the last one does not.
fn portions(unused: &[u64], mut needed: u64) -> Vec<u64> {
    let mut order: Vec<usize> = (0..unused.len()).collect();
    order.sort_by_key(|at| std::cmp::Reverse(unused[*at]));
    let mut portions = vec![0; unused.len()];
    for at in order {
        portions[at] = unused[at].div_ceil(2).min(needed);
        needed -= portions[at];
    }
    portions
}

async fn take_back(s_nssai: &SNssai, counted: Counted, asker: Option<&str>) -> bool {
    let plan = with_nsacf_context(|c| c.shares_to_lower(s_nssai, counted, asker)).flatten();
    let Some((slice, needed, shares)) = plan else {
        return false;
    };
    let mut asked = JoinSet::new();
    for given in shares.into_iter().filter(|given| !is_silent(&given.nf)) {
        asked.spawn(async move {
            let count = heard(&given, count_at(&given, counted).await)?;
            let unused = given.share.saturating_sub(count);
            (unused > 0).then_some((given, unused))
        });
    }
    let (shares, unused): (Vec<Given>, Vec<u64>) =
        asked.join_all().await.into_iter().flatten().unzip();
    let portions = portions(&unused, needed);
    let mut lowered = JoinSet::new();
    for (given, portion) in shares.into_iter().zip(portions) {
        if portion > 0 {
            let slice = slice.clone();
            let share = given.share - portion;
            lowered.spawn(async move { lower(&slice, counted, given, share).await });
        }
    }
    let freed = lowered.join_all().await.contains(&true);
    if freed {
        spawn_event_reports(&slice);
    }
    freed
}

/// Lower the limit of an NSACF to `share`. Whether the ledger has less for it now.
async fn lower(slice: &SNssai, counted: Counted, given: Given, share: u64) -> bool {
    let now = async {
        set_limit(&given, counted, share).await?;
        // It may have admitted more since it was asked. From now on it admits none above `share`.
        Ok(count_at(&given, counted).await?.max(share))
    };
    let Some(now) = heard(&given, now.await) else {
        return false;
    };
    let lowered = with_nsacf_context(|c| c.lower_share(slice, counted, &given, now)).flatten();
    let Some(eac) = lowered else {
        return false;
    };
    if let Some(eac) = eac {
        spawn_eac_notifications(eac);
    }
    log::info!(
        "NSACF {} has {now} of S-NSSAI[{}] for {counted:?} now, it did not use all of {}",
        given.nf,
        given.s_nssai.to_key(),
        given.share
    );
    true
}

fn is_silent(nf: &str) -> bool {
    let silent = SILENT.lock().unwrap_or_else(|e| e.into_inner());
    silent.get(nf).is_some_and(|until| *until > Instant::now())
}

/// The result of a request, or `None` after a log line. That NSACF keeps its share and is left
/// alone for a while: a late limit must not come after a newer one.
fn heard<T>(given: &Given, result: Result<T, String>) -> Option<T> {
    let mut silent = SILENT.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(heard) => {
            silent.remove(&given.nf);
            Some(heard)
        }
        Err(why) => {
            let mut clients = CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
            clients.retain(|(nf, _), _| *nf != given.nf);
            let before = silent.insert(given.nf.clone(), Instant::now() + LEFT_ALONE);
            let level = match before {
                None => log::Level::Warn,
                Some(_) => log::Level::Debug,
            };
            log::log!(
                level,
                "NSACF {} keeps its {} of S-NSSAI[{}], also what it does not use: {why}",
                given.nf,
                given.share,
                given.s_nssai.to_key()
            );
            None
        }
    }
}

/// How many UEs or sessions an NSACF has: the immediate report of a subscription that ends with
/// it (TS 29.536 §5.3.2.2.2).
async fn count_at(given: &Given, counted: Counted) -> Result<u64, String> {
    let (event, status, number) = match counted {
        Counted::Ues => ("NUM_OF_REGD_UES", "reachedNumUes", "numericValNumUes"),
        Counted::PduSessions => (
            "NUM_OF_ESTD_PDU_SESSIONS",
            "reachedNumPduSess",
            "numericValNumPduSess",
        ),
    };
    let own_uri = OWN_URI.get().ok_or("this NSACF has no address to name")?;
    // For an NSACF that does not end the subscription.
    let expiry = chrono::Utc::now() + chrono::Duration::seconds(60);
    let body = json!({
        "event": {
            "eventType": event,
            "eventFilter": [given.s_nssai.to_json()],
            "immediateFlag": true,
        },
        "eventNotifyUri": format!("{own_uri}/nsacf-callback/v1/slice-events"),
        "nfId": own_id(),
        "maxReports": 1,
        "expiry": expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    const SERVICE: &str = "nnsacf-slice-ee";
    let path = "/nnsacf-slice-ee/v1/subscriptions";
    let answer = post(given, SERVICE, path, &body, 201).await?;
    let count = &answer["report"]["sliceStautsInfo"][status][number];
    let count = count.as_u64();
    count.ok_or_else(|| "its answer has no numbers".to_string())
}

async fn set_limit(given: &Given, counted: Counted, share: u64) -> Result<(), String> {
    let number = match counted {
        Counted::Ues => "maxUesNumber",
        Counted::PduSessions => "maxPdusNumber",
    };
    let body = json!({ "snssai": given.s_nssai.to_json(), number: share });
    let path = "/nnsacf-nsac/v1/slices/local-configs/update";
    post(given, "nnsacf-nsac", path, &body, 204).await?;
    Ok(())
}

async fn post(
    given: &Given,
    service: &'static str,
    path: &str,
    body: &Value,
    expected: u16,
) -> Result<Value, String> {
    let post = async {
        let client = client_of(&given.nf, service).await?;
        let answer = client.post_json(path, body).await;
        answer.map_err(|e| e.to_string())
    };
    let limit = crate::primary::PATIENCE;
    let answer = tokio::time::timeout(limit, post).await;
    let answer = answer.map_err(|_| format!("no answer in {limit:?}"))??;
    let body = answer.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    if answer.status != expected {
        let cause = body["cause"].as_str().unwrap_or("no cause");
        return Err(format!("status {} from {service}, {cause}", answer.status));
    }
    Ok(body)
}

/// The client for a service of the NSACF `nf`, by its profile at the NRF.
async fn client_of(nf: &str, service: &'static str) -> Result<Arc<SbiClient>, String> {
    let now = Instant::now();
    let key = (nf.to_string(), service);
    let kept = {
        let clients = CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
        clients.get(&key).filter(|(until, _)| *until > now).cloned()
    };
    if let Some((_, client)) = kept {
        return Ok(client);
    }
    let (result, validity) = search(&[("target-nf-instance-id", nf)]).await?;
    let profiles = result["nfInstances"].as_array();
    let is_it = |profile: &&Value| {
        let id = profile["nfInstanceId"].as_str().unwrap_or_default();
        same_nf_instance_id(id, nf)
    };
    let profile = profiles.into_iter().flatten().find(is_it);
    let endpoint = profile.and_then(|profile| endpoint_of(profile, service));
    let (host, port) = endpoint.ok_or("the NRF does not have it")?;
    let client = client_to(&host, port);
    let mut clients = CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
    clients.insert(key, (now + validity, Arc::clone(&client)));
    Ok(client)
}

#[cfg(test)]
#[path = "tests/reclaim.rs"]
mod tests;
