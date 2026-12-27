//! The `mbSmfInfo` of this MB-SMF's profile at the NRF (TS 23.247 §7.1.2, TS 29.510
//! §6.1.6.2.85, #3116): what it serves by its configuration (`mbsmf.served`), and the
//! multicast sessions it has. An SMF with the join request of a UE finds it by them.

use crate::context::{MbsSession, MbsSessionType, PlmnId, Tmgi};
use crate::mbsmf_self;
use nextgcore_sbi::heartbeat;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::time::Duration;

/// `mbsmf.served` of the configuration file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ServedYaml {
    slices: Vec<SliceYaml>,
    tmgi: Option<TmgiYaml>,
    tai: Vec<TaiYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SliceYaml {
    s_nssai: SnssaiYaml,
    /// Every DNN if absent.
    dnn: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnssaiYaml {
    sst: u8,
    sd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TmgiYaml {
    start: String,
    end: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaiYaml {
    plmn_id: PlmnYaml,
    tac: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlmnYaml {
    mcc: String,
    mnc: String,
}

/// What this MB-SMF serves by its configuration. What is not configured is not restricted.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Served {
    /// The MBS Service IDs of the TMGIs it allocates, first and last.
    pub tmgis: Option<(u32, u32)>,
    /// The members of the `MbSmfInfo` that do not change.
    info: Map<String, Value>,
}

/// `text` as a number, when it is hexadecimal digits, as many as `lengths` allows.
fn hex(text: &str, lengths: &[usize]) -> Option<u32> {
    let valid = lengths.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| u32::from_str_radix(text, 16).ok())?
}

/// The key `mbsmf.served` of the file `path`, for the PLMN `plmn` of the TMGIs. Without the
/// file or the key nothing is restricted; a wrong entry is an error, which ends the start.
pub fn load(path: &str, plmn: &PlmnId) -> Result<Served, String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(Served::default());
    };
    parse(&text, plmn).map_err(|e| format!("mbsmf.served: {e}"))
}

fn parse(text: &str, plmn: &PlmnId) -> Result<Served, String> {
    let file: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    let served = file.get("mbsmf").and_then(|m| m.get("served"));
    let Some(served) = served.filter(|s| !s.is_null()) else {
        return Ok(Served::default());
    };
    let yaml: ServedYaml = serde_yaml::from_value(served.clone()).map_err(|e| e.to_string())?;
    let mut info = Map::new();

    let mut slices = Map::new();
    for (n, entry) in (1..).zip(yaml.slices) {
        let slice = match entry.s_nssai.sd.map(|sd| sd.to_ascii_lowercase()) {
            Some(sd) if hex(&sd, &[6]).is_none() => {
                return Err(format!("slices, entry {n}: the sd is not 6 hex digits"))
            }
            Some(sd) => json!({ "sst": entry.s_nssai.sst, "sd": sd }),
            // Every SD: "sd ... shall also be present ... with any value" (TS 29.571
            // `ExtSnssai`); "ffffff" is no SD (TS 23.003 §28.4.2).
            None => json!({ "sst": entry.s_nssai.sst, "sd": "ffffff", "wildcardSd": true }),
        };
        let dnns = entry.dnn.unwrap_or_else(|| vec!["*".to_string()]);
        if dnns.is_empty() || dnns.iter().any(|d| d.trim().is_empty()) {
            return Err(format!("slices, entry {n}: a DNN is empty"));
        }
        let dnns: Vec<Value> = dnns.iter().map(|dnn| json!({ "dnn": dnn })).collect();
        slices.insert(
            n.to_string(),
            json!({ "sNssai": slice, "dnnInfoList": dnns }),
        );
    }
    if !slices.is_empty() {
        info.insert("sNssaiInfoList".into(), slices.into());
    }

    let mut tmgis = None;
    if let Some(TmgiYaml { start, end }) = yaml.tmgi {
        let range = hex(&start, &[6]).zip(hex(&end, &[6]));
        let (first, last) = range
            .filter(|(first, last)| first <= last)
            .ok_or("tmgi: start and end are MBS Service IDs of 6 hex digits, in this order")?;
        tmgis = Some((first, last));
        let range = json!({
            "mbsServiceIdStart": start.to_ascii_lowercase(),
            "mbsServiceIdEnd": end.to_ascii_lowercase(),
            "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
        });
        info.insert("tmgiRangeList".into(), json!({ "1": range }));
    }

    let (mut tais, mut ranges) = (Vec::new(), Vec::new());
    for (n, entry) in (1..).zip(yaml.tai) {
        let PlmnYaml { mcc, mnc } = entry.plmn_id;
        crate::check_plmn_env(Some(&mcc), Some(&mnc))
            .map_err(|_| format!("tai, entry {n}: the plmn_id is not an MCC and an MNC"))?;
        if entry.tac.is_empty() {
            return Err(format!("tai, entry {n}: there is no tac"));
        }
        let plmn = json!({ "mcc": mcc, "mnc": mnc });
        let mut own = Vec::new();
        for tac in entry.tac {
            let (start, end) = tac.split_once('-').unwrap_or((&tac, &tac));
            let valid = hex(start, &[4, 6]).zip(hex(end, &[start.len()]));
            if valid.is_none_or(|(first, last)| first > last) {
                return Err(format!(
                    "tai, entry {n}: '{tac}' is not a TAC of 4 or 6 hex digits, or a range such \
                     as 000001-0000ff"
                ));
            }
            match start == end {
                true => tais.push(json!({ "plmnId": plmn, "tac": start })),
                false => own.push(json!({ "start": start, "end": end })),
            }
        }
        if !own.is_empty() {
            ranges.push(json!({ "plmnId": plmn, "tacRangeList": own }));
        }
    }
    for (member, list) in [("taiList", tais), ("taiRangeList", ranges)] {
        if !list.is_empty() {
            info.insert(member.into(), list.into());
        }
    }
    Ok(Served { tmgis, info })
}

impl Served {
    /// The `MbSmfInfo` with `sessions`. "When a Multicast MBS session is created and the MBS
    /// Session ID is not yet included in the MB-SMF profile" it is added (TS 23.247 §7.1.2):
    /// one in the TMGI range is included, but not its SSM, by which a UE can join as well.
    pub fn info(&self, sessions: &[MbsSession]) -> Value {
        let in_range = |tmgi: &Tmgi| {
            let [a, b, c] = tmgi.mbs_service_id;
            let id = u32::from_be_bytes([0, a, b, c]);
            tmgi.plmn_id == crate::default_plmn()
                && (self.tmgis).is_some_and(|(first, last)| (first..=last).contains(&id))
        };
        let own = sessions
            .iter()
            .filter(|s| s.session_type == MbsSessionType::Multicast)
            .filter(|s| s.ssm.is_some() || !in_range(&s.tmgi));
        let list: Map<String, Value> = own
            .map(|s| {
                let PlmnId { mcc, mnc } = &s.tmgi.plmn_id;
                let key = format!("{mcc}-{mnc}-{}", hex::encode(s.tmgi.mbs_service_id));
                (key, json!({ "mbsSessionId": s.identity() }))
            })
            .collect();
        let mut info = self.info.clone();
        if !list.is_empty() {
            info.insert("mbsSessionList".into(), list.into());
        }
        info.into()
    }
}

/// The `MbSmfInfo` as it is now.
pub fn current() -> Value {
    let ctx = mbsmf_self();
    let ctx = ctx.read();
    ctx.map_or_else(|_| json!({}), |c| c.served().info(&c.all_sessions()))
}

/// The sessions of this MB-SMF have changed, or it has just been registered. Not for a caller
/// that holds the lock of the context.
pub fn changed() {
    if let Ok(ctx) = mbsmf_self().read() {
        ctx.profile_changed.notify_one();
    }
}

/// Between two attempts to tell the NRF.
const RETRY: Duration = Duration::from_secs(5);

/// Keep the profile at the NRF up to date: one NFUpdate at a time, each with everything that
/// has changed since the one before.
pub async fn keep_up_to_date() {
    let Ok(changed) = mbsmf_self().read().map(|c| c.profile_changed.clone()) else {
        return;
    };
    loop {
        changed.notified().await;
        // A failed one is recorded like one that was sent, so it is remembered here.
        let mut failed = false;
        // Not registered: the registration has it all.
        while let Some(id) = heartbeat::registered_nf_instance_id() {
            let info = current();
            let recorded = heartbeat::registered_profile();
            if !failed && recorded.is_some_and(|p| p["mbSmfInfo"] == info) {
                break;
            }
            match heartbeat::update_profile_member(&id, "mbSmfInfo", info).await {
                Ok(()) => break,
                Err(e) => log::warn!("The NRF is not told of the MBS sessions: {e}"),
            }
            failed = true;
            tokio::time::sleep(RETRY).await;
        }
    }
}
