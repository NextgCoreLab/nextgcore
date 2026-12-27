//! Network Slice Replacement (TS 23.501 §5.15.19, TS 29.531 §5.3.2.5.1; #2994).
//!
//! The file `nssf.snssai_replacement_file` says which S-NSSAIs are unavailable and which ones
//! take their place. It is read again while the NSSF runs. Each subscription to
//! `SNSSAI_REPLACEMENT_REPORT` keeps what its consumer was told, and is notified of the
//! difference: so a new subscription, a change of the file and a restart are one case, and a
//! notification that fails is sent again.

use crate::context::{self, NssfSubscription, PlmnId, SNssai};
use crate::{home_plmn_from_yaml, with_nssf_context, PlmnYaml, SnssaiYaml};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The `NssfEventType` of the replacement (TS 29.531 Table 6.2.6.3.3-1).
pub const EVENT: &str = "SNSSAI_REPLACEMENT_REPORT";
/// How often the file is read, and the subscriptions are gone through.
const TICK: Duration = Duration::from_secs(1);
/// The longest pause between two tries for a consumer that does not take a notification.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// So many consumers are notified at the same time.
const AT_ONCE: usize = 32;

/// To which UEs a replacement applies (TS 29.571 §5.4.4.95). Without it: to all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mitigation {
    NewUes,
    Percent(u8),
}

/// An S-NSSAI that is unavailable, and the one that takes its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub snssai: SNssai,
    pub alternative: SNssai,
    /// The home PLMN of both. `None`: they are of the serving PLMN.
    pub home_plmn: Option<PlmnId>,
    pub mitigation: Option<Mitigation>,
    /// When the S-NSSAI is back, the replacement ends for new UEs only, and the PDU sessions
    /// on the alternative stay there.
    pub ends_for_new_ues: bool,
}

impl Replacement {
    fn is_for_the_same(&self, other: &Self) -> bool {
        self.snssai == other.snssai && self.home_plmn == other.home_plmn
    }

    /// A `SnssaiReplaceInfo` (TS 29.571 §5.4.5.2) with `status`.
    fn info(&self, status: &str) -> Value {
        let mut info = json!({ "snssai": context::snssai_to_json(&self.snssai), "status": status });
        if let Some(plmn) = &self.home_plmn {
            info["plmnId"] = json!({ "mcc": plmn.mcc, "mnc": plmn.mnc });
        }
        info
    }

    fn unavailable(&self) -> Value {
        let mut info = self.info("UNAVAILABLE");
        info["altSnssai"] = context::snssai_to_json(&self.alternative);
        match self.mitigation {
            Some(Mitigation::NewUes) => info["mitigationInfo"] = json!({ "newUesInd": true }),
            Some(Mitigation::Percent(ues)) => {
                info["mitigationInfo"] = json!({ "percValueNumUes": ues });
            }
            None => {}
        }
        info
    }

    fn available(&self) -> Value {
        let mut info = self.info("AVAILABLE");
        info["nsReplTerminInd"] = json!(if self.ends_for_new_ues {
            "NEW_UES_TERMINATION"
        } else {
            "ALL_UES_TERMINATION"
        });
        info
    }

    /// For the state file: all that both notifications say.
    fn to_persist_json(&self) -> Value {
        let mut all = self.unavailable();
        all["nsReplTerminInd"] = self.available()["nsReplTerminInd"].take();
        all
    }

    fn from_persist_json(v: &Value) -> Option<Self> {
        let mitigation = &v["mitigationInfo"];
        Some(Self {
            snssai: context::snssai_from_json(&v["snssai"])?,
            alternative: context::snssai_from_json(&v["altSnssai"])?,
            home_plmn: plmn_from_json(&v["plmnId"]),
            mitigation: match mitigation["percValueNumUes"].as_u64() {
                Some(ues) => Some(Mitigation::Percent(u8::try_from(ues).ok()?)),
                None => (mitigation["newUesInd"] == true).then_some(Mitigation::NewUes),
            },
            ends_for_new_ues: v["nsReplTerminInd"] == "NEW_UES_TERMINATION",
        })
    }
}

fn plmn_from_json(v: &Value) -> Option<PlmnId> {
    let digits = |key: &str, lengths: std::ops::RangeInclusive<usize>| {
        let text = v[key].as_str()?;
        (lengths.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())).then_some(text)
    };
    Some(PlmnId::new(digits("mcc", 3..=3)?, digits("mnc", 2..=3)?))
}

/// What a consumer subscribed to, `nsrpSubscribeInfo` (TS 29.531 §6.2.6.2.11), and what it was
/// told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interest {
    /// Empty: all S-NSSAIs.
    snssais: Vec<SNssai>,
    pub nf_type: String,
    nf_id: String,
    /// The PLMN of the S-NSSAIs, when it is not the serving one.
    plmn: Option<PlmnId>,
    told: Vec<Replacement>,
}

impl Interest {
    /// Reads `nsrpSubscribeInfo`. The error names what is wrong.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let text = |key: &str| match v[key].as_str() {
            Some(text) if !text.is_empty() => Ok(text.to_string()),
            _ => Err(format!("nsrpSubscribeInfo.{key} is missing or no string")),
        };
        let snssais = v["snssaiToSubscribe"]
            .as_array()
            .ok_or("nsrpSubscribeInfo.snssaiToSubscribe is missing or no array")?
            .iter()
            .map(context::snssai_from_json)
            .collect::<Option<_>>()
            .ok_or("nsrpSubscribeInfo.snssaiToSubscribe has a member that is no S-NSSAI")?;
        let plmn = match &v["plmnId"] {
            Value::Null => None,
            given => Some(plmn_from_json(given).ok_or("nsrpSubscribeInfo.plmnId is no PLMN ID")?),
        };
        Ok(Self {
            snssais,
            nf_type: text("nfType")?,
            nf_id: text("nfId")?,
            plmn,
            told: Vec::new(),
        })
    }

    pub fn to_json(&self) -> Value {
        let snssais: Vec<Value> = self.snssais.iter().map(context::snssai_to_json).collect();
        let mut v = json!({
            "snssaiToSubscribe": snssais,
            "nfType": self.nf_type,
            "nfId": self.nf_id,
        });
        if let Some(plmn) = &self.plmn {
            v["plmnId"] = json!({ "mcc": plmn.mcc, "mnc": plmn.mnc });
        }
        v
    }

    pub fn told_to_persist(&self) -> Vec<Value> {
        self.told.iter().map(Replacement::to_persist_json).collect()
    }

    pub fn restore_told(&mut self, told: &Value) {
        let told = told.as_array().map(Vec::as_slice).unwrap_or_default();
        self.told = told
            .iter()
            .filter_map(Replacement::from_persist_json)
            .collect();
    }

    /// The consumer knows this now.
    pub fn was_told(&mut self, told: Vec<Replacement>) {
        self.told = told;
    }

    /// Takes over what the consumer was told under the subscription before this one.
    pub fn follows(&mut self, before: &Self) {
        self.told.clone_from(&before.told);
    }

    fn covers(&self, replacement: &Replacement) -> bool {
        self.plmn == replacement.home_plmn
            && (self.snssais.is_empty() || self.snssais.contains(&replacement.snssai))
    }

    /// The `altNssai` that the consumer has to get, and what it knows after it. `None`: it knows
    /// everything.
    fn due(&self, in_force: &[Replacement]) -> Option<(Vec<Value>, Vec<Replacement>)> {
        let now: Vec<Replacement> = in_force
            .iter()
            .filter(|r| self.covers(r))
            .cloned()
            .collect();
        let changed = now.iter().filter(|r| !self.told.contains(r));
        let ended = self
            .told
            .iter()
            .filter(|told| self.covers(told) && !now.iter().any(|r| r.is_for_the_same(told)));
        let infos: Vec<Value> = changed
            .map(Replacement::unavailable)
            .chain(ended.map(Replacement::available))
            .collect();
        (!infos.is_empty()).then_some((infos, now))
    }
}

/// One entry of the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryYaml {
    snssai: SnssaiYaml,
    alternative: SnssaiYaml,
    home_plmn: Option<PlmnYaml>,
    #[serde(default)]
    new_ues_only: bool,
    percent_of_ues: Option<u8>,
    #[serde(default)]
    ends_for_new_ues_only: bool,
}

/// Reads the text of the file. One wrong entry refuses all of it, and so does an empty file: no
/// replacement is written `[]`.
pub fn parse(text: &str) -> Result<Vec<Replacement>, String> {
    // An `Option`, as an empty file would else be an empty list.
    let entries: Option<Vec<EntryYaml>> =
        serde_yaml::from_str(text).map_err(|e| format!("no list of replacements: {e}"))?;
    let entries = entries.ok_or("no list of replacements: the file is empty")?;
    let mut all: Vec<Replacement> = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("entry {}", i + 1);
        let one = replacement(&at, entry)?;
        if all.iter().any(|r| r.is_for_the_same(&one)) {
            return Err(format!("{at}: its S-NSSAI has an entry already"));
        }
        all.push(one);
    }
    let is_replaced = |r: &Replacement| {
        all.iter()
            .any(|o| o.snssai == r.alternative && o.home_plmn == r.home_plmn)
    };
    if let Some(i) = all.iter().position(is_replaced) {
        return Err(format!("entry {}: its alternative is replaced too", i + 1));
    }
    Ok(all)
}

fn replacement(at: &str, entry: &EntryYaml) -> Result<Replacement, String> {
    let snssai = |key: &str, y: &SnssaiYaml| {
        let sd = match y.sd.as_deref() {
            None => None,
            Some(sd) if sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()) => {
                context::sd_from_hex(sd).flatten()
            }
            Some(_) => return Err(format!("{at}: {key}.sd is not six hexadecimal digits")),
        };
        Ok(SNssai::new(y.sst, sd))
    };
    let mitigation = match (entry.new_ues_only, entry.percent_of_ues) {
        (false, None) => None,
        (true, None) => Some(Mitigation::NewUes),
        (false, Some(ues)) if ues <= 100 => Some(Mitigation::Percent(ues)),
        (false, Some(_)) => return Err(format!("{at}: percent_of_ues is over 100")),
        (true, Some(_)) => {
            return Err(format!(
                "{at}: new_ues_only and percent_of_ues exclude each other"
            ))
        }
    };
    let home_plmn = entry.home_plmn.as_ref();
    Ok(Replacement {
        snssai: snssai("snssai", &entry.snssai)?,
        alternative: snssai("alternative", &entry.alternative)?,
        home_plmn: home_plmn.map(|p| home_plmn_from_yaml(at, p)).transpose()?,
        mitigation,
        ends_for_new_ues: entry.ends_for_new_ues_only,
    })
}

/// Reads the file at the start. One that cannot be used fails the start.
pub fn load(path: &Path) -> Result<Vec<Replacement>, String> {
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|text| parse(&text))
        .map_err(|e| format!("nssf.snssai_replacement_file {}: {e}", path.display()))
}

/// The file while the NSSF runs.
struct Watched {
    path: PathBuf,
    /// The text, or the error, of the last reading.
    last: Result<String, String>,
    /// `last` was applied, or refused.
    is_done: bool,
}

impl Watched {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            last: Ok(String::new()),
            is_done: true,
        }
    }

    /// Takes one more reading. A text counts when two readings in a row give it, so that a file
    /// that is just written is not taken half. One that cannot be used changes nothing.
    fn take(&mut self, read: Result<String, String>) -> Option<Vec<Replacement>> {
        if self.last != read {
            self.last = read;
            self.is_done = false;
            return None;
        }
        if std::mem::replace(&mut self.is_done, true) {
            return None;
        }
        match self.last.clone().and_then(|text| parse(&text)) {
            Ok(replacements) => Some(replacements),
            Err(e) => {
                log::error!(
                    "{}: {e}. The replacements stay as they are",
                    self.path.display()
                );
                None
            }
        }
    }

    async fn read(&mut self) -> Option<Vec<Replacement>> {
        let path = self.path.clone();
        let read = tokio::task::spawn_blocking(move || {
            std::fs::read_to_string(path).map_err(|e| e.to_string())
        });
        let read = read.await.ok()?;
        self.take(read)
    }
}

/// Where the notifications of one subscription are.
struct Turn {
    is_under_way: bool,
    failed: u32,
    not_before: Instant,
}

/// The subscriptions with a notification that is under way or that failed.
#[derive(Default)]
pub struct Notifier {
    turns: Mutex<HashMap<String, Turn>>,
}

impl Notifier {
    fn turns(&self) -> MutexGuard<'_, HashMap<String, Turn>> {
        self.turns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notifies the consumers that do not know the present state.
    pub fn notify_due(self: &Arc<Self>) {
        let (in_force, subs) = with_nssf_context(|c| {
            let now = nextgcore_sbi::datetime::now_epoch_secs();
            (
                c.replacements().unwrap_or_default(),
                c.replacement_subscriptions(now),
            )
        })
        .unwrap_or_default();
        let mut turns = self.turns();
        turns.retain(|id, turn| {
            turn.is_under_way || subs.iter().any(|sub| &sub.subscription_id == id)
        });
        let mut under_way = turns.values().filter(|turn| turn.is_under_way).count();
        for sub in subs {
            let id = sub.subscription_id.clone();
            let failed = match turns.get(&id) {
                Some(turn) if turn.is_under_way || Instant::now() < turn.not_before => continue,
                Some(turn) => turn.failed,
                None => 0,
            };
            let Some((infos, told)) = sub.replacement.as_ref().and_then(|i| i.due(&in_force))
            else {
                turns.remove(&id);
                continue;
            };
            if under_way >= AT_ONCE {
                break;
            }
            under_way += 1;
            let turn = Turn {
                is_under_way: true,
                failed,
                not_before: Instant::now(),
            };
            turns.insert(id, turn);
            tokio::spawn(self.clone().notify(sub, infos, told));
        }
    }

    async fn notify(
        self: Arc<Self>,
        sub: NssfSubscription,
        infos: Vec<Value>,
        told: Vec<Replacement>,
    ) {
        let id = sub.subscription_id.clone();
        let body = json!({ "subscriptionId": id, "altNssai": infos });
        let arrived = crate::post_notification(&sub, &body).await;
        if arrived {
            with_nssf_context(|c| c.replacement_told(&id, told));
        }
        let mut turns = self.turns();
        if arrived {
            turns.remove(&id);
        } else if let Some(turn) = turns.get_mut(&id) {
            turn.is_under_way = false;
            turn.failed = turn.failed.saturating_add(1);
            turn.not_before = Instant::now() + pause_after(turn.failed);
        }
    }
}

/// The pause after so many tries that failed in a row: 2 s, 4 s, 8 s, up to a minute.
fn pause_after(failed: u32) -> Duration {
    Duration::from_secs(1 << failed.min(6)).min(LONGEST_PAUSE)
}

/// Puts `replacements` in force.
pub fn apply(replacements: Vec<Replacement>) {
    log::info!("{} S-NSSAI(s) are replaced now", replacements.len());
    for r in &replacements {
        let home = r.home_plmn.as_ref();
        let home = home.map(|p| format!(" of the home PLMN {}-{}", p.mcc, p.mnc));
        log::info!(
            "S-NSSAI {}{} is replaced by {}",
            context::snssai_to_json(&r.snssai),
            home.unwrap_or_default(),
            context::snssai_to_json(&r.alternative)
        );
    }
    with_nssf_context(|c| c.set_replacements(Some(replacements)));
}

/// Follows the file, and notifies the consumers. Runs as long as the NSSF, also without a file:
/// a consumer may still have to hear that a replacement of before the restart has ended.
pub async fn run(file: Option<PathBuf>) {
    let mut file = file.map(Watched::new);
    let notifier = Arc::new(Notifier::default());
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(file) = &mut file {
            if let Some(new) = file.read().await {
                let old = with_nssf_context(|c| c.replacements()).flatten();
                if old.as_ref() != Some(&new) {
                    apply(new);
                }
            }
        }
        notifier.notify_due();
    }
}
