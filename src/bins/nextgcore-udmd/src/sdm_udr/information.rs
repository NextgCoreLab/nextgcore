//! The information for the UE itself in the am-data (#2790): steering of roaming (`sorInfo`)
//! and the UE parameters update (`upuInfo`).
//!
//! The UDR has it unprotected. It leaves this UDM only as the AUSF protected it (TS 33.501
//! §6.14.2.1, §6.15.2.1), so a change of it is not passed on as the other changes are:
//! [`take_out`] takes it out of them, and the SUPI is marked in its [`Told`]. A worker of its
//! own for the SUPI then has the AUSF protect what the UDR has now, and tells the AMF that is
//! registered for the UE (TS 33.501 §6.14.2.2 step 2, §6.15.2.1 step 5). So an AUSF that does
//! not answer holds up no other change.
//!
//! What is not delivered is sent with the next registration, as the am-data of each has it.
//! UE parameters that the UE acknowledged are not sent again, except to another device
//! (another PEI). The steering goes with every registration: a UE whose USIM says that it
//! expects it takes its absence for a failed check (TS 23.122 Annex C), and nothing tells
//! this UDM what the USIM says.

use super::*;
use crate::sor::Unprotected;
use tokio::sync::Semaphore;

/// What the am-data has for the UE itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Sor,
    Upu,
}

impl Kind {
    const ALL: [Kind; 2] = [Kind::Sor, Kind::Upu];

    /// Its member in the am-data.
    fn member(self) -> &'static str {
        match self {
            Kind::Sor => "sorInfo",
            Kind::Upu => "upuInfo",
        }
    }
}

/// UE parameters that a UE has, or was sent, in one device, since the default configured NSSAI
/// is stored in the device: a digest of the `upuDataList` and the PEI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UeParameters {
    digest: String,
}

impl UeParameters {
    fn new(upu_data_list: &Value, pei: &str) -> Self {
        let both = json!([upu_data_list, pei]).to_string();
        let digest = nextgcore_crypt::sha::sha256(both.as_bytes());
        Self {
            digest: crate::nudm_handler::bytes_to_hex(&digest),
        }
    }
}

/// At most this many UEs have their information protected and sent at a time after a change:
/// one for many subscribers must not flood the AUSF.
const AT_ONCE: usize = 8;
static LIMIT: Semaphore = Semaphore::const_new(AT_ONCE);

/// Protecting and sending of one UE's information takes turns, so that the UE gets the
/// counters of the AUSF in their order. UEs share the locks.
static TURNS: [tokio::sync::Mutex<()>; 64] = [const { tokio::sync::Mutex::const_new(()) }; 64];

/// How long an answer with am-data waits for its turn.
const TURN_WAIT: Duration = Duration::from_secs(1);

fn turn(supi: &str) -> &'static tokio::sync::Mutex<()> {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    supi.hash(&mut hasher);
    &TURNS[(hasher.finish() % TURNS.len() as u64) as usize]
}

/// SUPI -> the generation of its running worker.
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static WORKERS: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

/// Take the information for the UE out of `changes`: what of it changed.
pub(super) fn take_out(changes: &mut BySet<Vec<Value>>) -> BTreeSet<Kind> {
    let mut changed = BTreeSet::new();
    let Some(am_data) = changes.get_mut("am-data") else {
        return changed;
    };
    am_data.retain_mut(|change| {
        let path = change["path"].as_str().unwrap_or_default();
        let named = path.trim_start_matches('/').split('/').next();
        if let Some(kind) = Kind::ALL
            .into_iter()
            .find(|kind| Some(kind.member()) == named)
        {
            changed.insert(kind);
            return false;
        }
        if !path.is_empty() {
            return true;
        }
        // The whole am-data.
        let mut found = false;
        for kind in Kind::ALL {
            let mut of = |value: &str| {
                change
                    .get_mut(value)?
                    .as_object_mut()?
                    .remove(kind.member())
            };
            let (old, new) = (of("origValue"), of("newValue"));
            found |= old.is_some() || new.is_some();
            if old != new {
                changed.insert(kind);
            }
        }
        !found || change.get("origValue") != change.get("newValue")
    });
    if am_data.is_empty() {
        changes.remove("am-data");
    }
    changed
}

/// Mark `kinds` in `told` as to be sent.
pub(super) fn mark(told: &mut Told, kinds: BTreeSet<Kind>) {
    if !kinds.is_empty() && crate::notify::notifications_enabled() {
        told.seq += 1;
        for kind in kinds {
            told.waiting.insert(kind.member().to_string(), told.seq);
        }
    }
}

/// Start `supi`'s worker, if something waits and none runs.
pub(super) fn spawn(supi: &str) {
    if told(supi).is_none_or(|told| told.waiting.is_empty()) {
        return;
    }
    let generation = GENERATION.load(Ordering::SeqCst);
    let mut workers = lock(&WORKERS);
    let workers = workers.get_or_insert_with(HashMap::new);
    if workers.insert(supi.to_string(), generation) == Some(generation) {
        return;
    }
    let supi = supi.to_string();
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        Box::pin(work(&supi, generation)).await;
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    });
}

/// Send what waits for `supi`, and again with backoff what gets no answer, until
/// [`retry_window`] has passed.
async fn work(supi: &str, generation: u64) {
    let alive = || GENERATION.load(Ordering::SeqCst) == generation;
    let mut tried: BTreeMap<String, u64> = BTreeMap::new();
    let (mut attempt, mut first_try) = (0u32, std::time::Instant::now());
    loop {
        {
            // A mark is set under this lock and the worker started after it, so none is
            // missed between this look and the end.
            let _held = STATE_LOCK.lock().await;
            if !alive() {
                return;
            }
            let waiting = told(supi).map(|told| told.waiting).unwrap_or_default();
            if waiting.is_empty() {
                if let Some(workers) = lock(&WORKERS).as_mut() {
                    workers.remove(supi);
                }
                return;
            }
            if waiting != tried {
                (tried, attempt, first_try) = (waiting, 0, std::time::Instant::now());
            }
        }
        let again = {
            let _permit = LIMIT.acquire().await;
            let _turn = turn(supi).lock().await;
            send(supi).await
        };
        attempt += 1;
        let give_up = !again.is_empty()
            && attempt >= RETRY_MIN_TRIES
            && first_try.elapsed() >= retry_window();
        if give_up {
            let what: Vec<&str> = again.iter().map(|kind| kind.member()).collect();
            log::warn!(
                "{} of a UE not delivered in {attempt} tries: it goes with the next registration",
                what.join(" and ")
            );
        }
        if again.is_empty() || give_up {
            done(supi, &tried, generation).await;
            continue;
        }
        let member = |kind: &Kind| kind.member().to_string();
        let again: BTreeSet<String> = again.iter().map(member).collect();
        let sent = tried.clone().into_iter();
        let sent: BTreeMap<String, u64> = sent.filter(|(k, _)| !again.contains(k)).collect();
        tried.retain(|kind, _| again.contains(kind));
        done(supi, &sent, generation).await;
        tokio::time::sleep(retry_backoff(attempt)).await;
    }
}

/// Take the marks `sent` of `supi` away, except where a later change set another one.
async fn done(supi: &str, sent: &BTreeMap<String, u64>, generation: u64) {
    if sent.is_empty() {
        return;
    }
    change_told(supi, Some(generation), |told| {
        let before = told.waiting.len();
        told.waiting.retain(|kind, seq| sent.get(kind) != Some(seq));
        told.waiting.len() != before
    })
    .await;
}

/// Change what is kept of `supi` and write it, if `change` says that it did. With a
/// `generation`, only while it is the current one.
pub(super) async fn change_told(
    supi: &str,
    generation: Option<u64>,
    change: impl FnOnce(&mut Told) -> bool,
) {
    let held = STATE_LOCK.lock().await;
    if generation.is_some_and(|of| of != GENERATION.load(Ordering::SeqCst)) {
        return;
    }
    let mut now = told(supi).unwrap_or_default();
    if !change(&mut now) {
        return;
    }
    set_told(supi, Some(now).filter(|told| *told != Told::default()));
    if let Err(e) = persist_locked(&held, &[Rec::Told(supi)]).await {
        log::error!("the state of the information for a UE not written: {e}");
    }
}

/// Send what waits for `supi` to the AMF that is registered for it. What is to be tried
/// again; the rest was sent, or goes with the next registration.
async fn send(supi: &str) -> Vec<Kind> {
    let Some(state) = told(supi) else {
        return Vec::new();
    };
    let waits = |kind: &Kind| state.waiting.contains_key(kind.member());
    let waiting: Vec<Kind> = Kind::ALL.into_iter().filter(waits).collect();
    let client = crate::uecm::UdrClient::Live;
    let Some(amfs) = crate::uecm::registered_amfs(supi, &client).await else {
        return waiting;
    };
    // The one over 3GPP access first; the same UE gets the information once.
    let of = |amf: &crate::uecm::RegisteredAmf| {
        let is_it = |id: &Option<String>| {
            id.as_ref()
                .is_some_and(|id| id.eq_ignore_ascii_case(&amf.id))
        };
        let mut subs = am_data_subscriptions(supi);
        subs.retain(|sub| is_it(&sub.nf_instance_id) && (sub.owner.is_none() || is_it(&sub.owner)));
        subs
    };
    let subs: Vec<UdmSdmSubscription> = amfs.iter().flat_map(of).collect();
    // Without the am-data as it is now, the next look at the UDR comes first.
    let Some(am_data) = state.docs.get("am-data") else {
        return waiting;
    };
    if !crate::upu::has_source(am_data) {
        forget_acknowledged(supi).await;
    }
    if subs.is_empty() {
        return Vec::new();
    }
    let (mut again, mut changes, mut sent) = (Vec::new(), Vec::new(), Vec::new());
    for kind in waiting {
        let protected = match kind {
            Kind::Sor => crate::sor::protect_for(supi, am_data).await,
            Kind::Upu => crate::upu::protect_for(supi, am_data, device_of(&amfs)).await,
        };
        match protected {
            Ok(Some(info)) => {
                let path = format!("/{}", kind.member());
                changes.push(json!({"op": "ADD", "path": path, "newValue": info}));
                sent.push(kind);
            }
            Ok(None) => {}
            Err(Unprotected::NoAnswer) => again.push(kind),
            Err(Unprotected::Refused) => log::warn!(
                "{} of a UE is not protected by the AUSF: it goes with the next registration",
                kind.member()
            ),
        }
    }
    if changes.is_empty() {
        return again;
    }
    for sub in &subs {
        let items = vec![json!({
            "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
            "changes": changes,
        })];
        match tell(supi, sub, items).await {
            Answer::Taken => break,
            // Another subscription of the AMF may be the one it has.
            Answer::Gone => {}
            Answer::Refused(status) => {
                log::warn!(
                    "the AMF refused the information for a UE ({status}), as one of an older \
                     version does: it goes with the next registration"
                );
                break;
            }
            Answer::None => {
                again.extend(sent);
                break;
            }
        }
    }
    again
}

/// The subscriptions to the am-data of `supi` that have not ended.
fn am_data_subscriptions(supi: &str) -> Vec<UdmSdmSubscription> {
    let mut subs = provisioned_data_subscriptions(supi);
    let now = crate::context::now_unix_secs();
    subs.retain(|sub| {
        let mut uris = sub.monitored_resource_uris.iter();
        !sub.is_expired(now)
            && sub.callback_reference.is_some()
            && uris.any(|uri| data_set_of(supi, uri).is_some_and(|(set, _)| set == "am-data"))
    });
    subs
}

/// The device of a UE, when each AMF that is registered for it says the same one.
fn device_of(amfs: &[crate::uecm::RegisteredAmf]) -> Option<String> {
    let pei = amfs.first()?.pei.clone()?;
    let same = |amf: &crate::uecm::RegisteredAmf| amf.pei.as_ref() == Some(&pei);
    amfs.iter().all(same).then_some(pei)
}

/// The device of `supi`, as the registrations in the UDR name it. `None` when it is not known.
pub(crate) async fn device(supi: &str) -> Option<String> {
    let client = crate::uecm::UdrClient::Live;
    device_of(&crate::uecm::registered_amfs(supi, &client).await?)
}

/// Whether the UE `supi` acknowledged `upu_data_list` in the device `pei`.
pub(crate) fn has_parameters(supi: &str, upu_data_list: &Value, pei: Option<&str>) -> bool {
    let acknowledged = told(supi).and_then(|told| told.acknowledged);
    acknowledged.is_some() && acknowledged == pei.map(|pei| UeParameters::new(upu_data_list, pei))
}

/// `upu_data_list` is being sent to `supi` in the device `pei`: what an acknowledgement is of.
pub(crate) fn parameters_sent(supi: &str, upu_data_list: &Value, pei: Option<String>) {
    let sent = pei.map(|pei| UeParameters::new(upu_data_list, &pei));
    if let Ok(context) = udm_self().read() {
        context.upu_set_sent(supi, sent);
    }
}

/// The UE `supi` acknowledged `parameters`.
pub(crate) async fn acknowledged(supi: &str, parameters: UeParameters) {
    change_told(supi, None, |told| {
        let new = Some(parameters);
        let changed = told.acknowledged != new;
        told.acknowledged = new;
        changed
    })
    .await;
}

/// The subscriber `supi` has no UE parameters any more, or is none.
pub(crate) async fn forget_acknowledged(supi: &str) {
    if told(supi).is_some_and(|told| told.acknowledged.is_some()) {
        change_told(supi, None, |told| told.acknowledged.take().is_some()).await;
    }
}

/// What is known of a UE before its am-data is read from the UDR: the changes that wait to be
/// sent, which the UDR has all, and the number of the last change. It may not have a later one.
pub(crate) struct Marks {
    waiting: BTreeMap<String, u64>,
    seq: u64,
    slices_changed: Option<String>,
}

pub(crate) fn marks(supi: &str) -> Marks {
    let told = told(supi).unwrap_or_default();
    Marks {
        waiting: told.waiting,
        seq: told.seq,
        slices_changed: told.slices_changed,
    }
}

/// `am_data`, as the UDR gave it for `supi`, with the information for the UE protected, or
/// without it, and with the time of a change of the slices that the UE has not acknowledged. The
/// changes that waited `before` the UDR was asked are then on their way.
///
/// Information that changed since then is sent after this answer, also when the AMF has it
/// already: the older one in the answer has the later counter, and the UE would keep it
/// (#3573).
pub(crate) async fn protected_am_data(supi: &str, am_data: String, before: Marks) -> String {
    let _turn = tokio::time::timeout(TURN_WAIT, turn(supi).lock()).await;
    let am_data = slice_change::in_am_data(am_data, before.slices_changed.as_deref());
    let read: Value = serde_json::from_str(&am_data).unwrap_or_default();
    let am_data = crate::sor::maybe_inject_sor_info(supi, am_data).await;
    let am_data = crate::upu::maybe_inject_upu_info(supi, am_data).await;
    if before.waiting.is_empty() && marks(supi).seq == before.seq {
        return am_data;
    }
    let has: Value = serde_json::from_str(&am_data).unwrap_or_default();
    let answered = |kind: &str| has.get(kind).is_some();
    let generation = GENERATION.load(Ordering::SeqCst);
    change_told(supi, Some(generation), |told| {
        let waited = told.waiting.len();
        told.waiting
            .retain(|kind, seq| !answered(kind) || before.waiting.get(kind) != Some(seq));
        let gone = told.waiting.len() != waited;
        if told.seq == before.seq {
            return gone;
        }
        let Some(now) = told.docs.get("am-data") else {
            return gone;
        };
        let is_old = |kind: &Kind| {
            let member = kind.member();
            answered(member) && read.get(member) != now.get(member)
        };
        let old: BTreeSet<Kind> = Kind::ALL.into_iter().filter(is_old).collect();
        if old.contains(&Kind::Upu) {
            // The UE does not keep them when it gets the older ones now.
            told.acknowledged = None;
        }
        let again = !old.is_empty();
        mark(told, old);
        gone || again
    })
    .await;
    spawn(supi);
    am_data
}

/// The last SUPI that [`sweep_acknowledged`] looked at; the next one starts after it.
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static SWEPT: Mutex<Option<String>> = Mutex::new(None);

/// Forget the acknowledged UE parameters of subscribers that are gone, or that have none any
/// more, and the change of the slices of those that are gone. Those with a leg are left out: a
/// change is told for them. At most
/// [`SWEEP_MAX_LOOKUPS`] are looked up, and none after a UDR that does not answer.
pub(super) async fn sweep_acknowledged() {
    let known = |(supi, told): (&String, &Told)| {
        let is_kept = told.acknowledged.is_some() || told.slices_changed.is_some();
        is_kept.then(|| supi.clone())
    };
    let kept: BTreeSet<String> = lock(&TOLD)
        .as_ref()
        .map(|all| all.iter().filter_map(known).collect())
        .unwrap_or_default();
    let from = lock(&SWEPT).clone().unwrap_or_default();
    let (before, after): (Vec<String>, Vec<String>) =
        kept.into_iter().partition(|supi| *supi <= from);
    let without_leg = after
        .iter()
        .chain(&before)
        .filter(|supi| leg(supi).is_none());
    for supi in without_leg.take(SWEEP_MAX_LOOKUPS) {
        *lock(&SWEPT) = Some(supi.clone());
        let gone = match udr_call(supi, SbiRequest::get(udr_data_path(supi, "am-data"))).await {
            Ok(resp) if resp.status == 404 => {
                slice_change::forget(supi).await;
                true
            }
            Ok(resp) if resp.status == 200 => {
                json_body(&resp).is_some_and(|am_data| !crate::upu::has_source(&am_data))
            }
            _ => return,
        };
        if gone {
            forget_acknowledged(supi).await;
        }
    }
}

/// After a restart: what waited goes on. A queue of an older version may still have the
/// information for the UE in its changes.
pub(super) fn restore(
    queues: &mut HashMap<String, VecDeque<Queued>>,
    told: &mut HashMap<String, Told>,
) {
    for (supi, queue) in queues {
        for queued in queue {
            let kinds = take_out(&mut queued.changes);
            if !kinds.is_empty() {
                mark(told.entry(supi.clone()).or_default(), kinds);
            }
        }
    }
}

/// Start the workers of a restored state.
pub(super) fn spawn_all() {
    for supi in keys_of(&TOLD) {
        spawn(&supi);
    }
}

/// Tests: as a new process.
#[cfg(test)]
pub(super) fn clear() {
    *lock(&WORKERS) = None;
    *lock(&SWEPT) = None;
}
