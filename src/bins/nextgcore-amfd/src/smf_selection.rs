//! The DNN of a new PDU session, from the UE's SMF Selection Subscription data (TS 23.501
//! §5.6.1, TS 23.502 §4.3.2.2.1 step 2, TS 24.501 §5.4.5.2.3 and §5.4.5.3.1), and the SMF for
//! it, from what the discovered SMFs say they serve (TS 23.501 §6.3.2, #2813).

use nextgcore_sbi::context::{global_context, NfInstance};
use nextgcore_sbi::delegated::{Factor, Producer, Wanted};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::encode_query_value;
use serde_json::{json, Map, Value};

use crate::context::{SNssai, Tai5gs};
use crate::sbi_path::{self, SbiError, SbiResult};
use crate::slice_selection::{normal, snssai_to_json};

/// The members of the `SmfSelectionSubscriptionData` (TS 29.503 §6.1.6.2.5) this AMF acts on.
pub const APPLIED_MEMBERS: [&str; 2] = ["subscribedSnssaiInfos", "supportedFeatures"];

/// The wildcard DNN (TS 29.571 §5.4.2 `WildcardDnn`).
const WILDCARD: &str = "*";

/// A DNN of `amf.default_dnn`, for the slices whose subscription has no default DNN.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfiguredDnn {
    pub s_nssai: SNssai,
    pub dnn: String,
}

/// The network identifier of `dnn`, without the operator identifier a UE may add
/// (TS 23.003 §9A: `<NI>.mnc<MNC>.mcc<MCC>.gprs`).
fn network_identifier(dnn: &str) -> &str {
    let labels: Vec<&str> = dnn.rsplitn(4, '.').collect();
    let digits = |label: &str, name: &str| {
        label.len() == 6
            && label.is_char_boundary(3)
            && label[..3].eq_ignore_ascii_case(name)
            && label[3..].bytes().all(|b| b.is_ascii_digit())
    };
    match labels[..] {
        [gprs, mcc, mnc, ni]
            if gprs.eq_ignore_ascii_case("gprs") && digits(mcc, "mcc") && digits(mnc, "mnc") =>
        {
            ni
        }
        _ => dnn,
    }
}

fn same_dnn(a: &str, b: &str) -> bool {
    network_identifier(a).eq_ignore_ascii_case(network_identifier(b))
}

/// The `dnnInfos` that `data` has for `slice`. A subscription to the SST alone is for each
/// slice of it that has no entry of its own, as the SMF reads it.
fn dnn_infos<'a>(data: &'a Value, slice: &SNssai) -> Option<&'a Vec<Value>> {
    let slices = data.get("subscribedSnssaiInfos")?.as_object()?;
    let of = |key: &str| {
        let entry = slices.iter().find(|(k, _)| k.eq_ignore_ascii_case(key));
        entry.map(|(_, info)| info)
    };
    let sst = format!("{:02x}", slice.sst);
    normal(slice)
        .sd
        .and_then(|sd| of(&format!("{sst}-{sd:06x}")))
        .or_else(|| of(&sst))
        .or_else(|| of(&format!("{sst}-ffffff")))?
        .get("dnnInfos")?
        .as_array()
}

/// The DNN the AMF determines for a new PDU session on `slice` for which the UE named
/// `requested`: the default DNN of the subscription when it named none, else the one that is
/// configured. `Ok(None)` when there is neither: the SMF decides.
///
/// `Err` has the DNN that is not subscribed for the slice, when no wildcard DNN is. With no
/// SMF Selection Subscription data for the slice nothing is refused here.
pub fn determine_dnn(
    data: Option<&Value>,
    slice: &SNssai,
    requested: Option<&str>,
    configured: &[ConfiguredDnn],
) -> Result<Option<String>, String> {
    let Some(infos) = data.and_then(|d| dnn_infos(d, slice)) else {
        return Ok(requested.map(str::to_string));
    };
    let name = |info: &Value| info["dnn"].as_str().map(str::to_string);
    let configured = || {
        let of_slice = |c: &&ConfiguredDnn| normal(&c.s_nssai) == normal(slice);
        configured.iter().find(of_slice).map(|c| c.dnn.clone())
    };
    let dnn = match requested {
        Some(dnn) => dnn.to_string(),
        None => {
            let default = infos
                .iter()
                .filter(|info| info["defaultDnnIndicator"] == true)
                .filter_map(name)
                .find(|dnn| dnn != WILDCARD);
            match default.or_else(configured) {
                Some(dnn) => dnn,
                None => return Ok(None),
            }
        }
    };
    let subscribed = |s: String| s == WILDCARD || same_dnn(&s, &dnn);
    if infos.iter().filter_map(name).any(subscribed) {
        Ok(Some(dnn))
    } else {
        Err(dnn)
    }
}

/// What an SMF has to serve for a new PDU session.
#[derive(Debug, Clone)]
pub struct SessionToServe {
    pub s_nssai: SNssai,
    /// `None`: the SMF decides it, so any DNN will do.
    pub dnn: Option<String>,
    /// Where the UE is.
    pub tai: Tai5gs,
    /// The UE is on non-3GPP access.
    pub non_3gpp: bool,
    /// The IDs of the network slice instances that the NSSF selected for the slice (#3619). An
    /// SMF of one of them is preferred, and any other will do.
    pub instances: Vec<String>,
}

/// The SMF for a new PDU session.
#[derive(Debug, Clone)]
pub struct SelectedSmf {
    pub producer: Producer,
    /// The session, when only an SMF that serves it can take the place of this one.
    pub serves: Option<SessionToServe>,
    /// What to ask the SCP for when it finds no `producer`.
    pub or_else: Option<Producer>,
}

impl SelectedSmf {
    /// The SMF at `endpoint`, or another one if that cannot be reached.
    pub fn at((host, port): (String, u16)) -> Self {
        Self {
            producer: Producer::At(host, port),
            serves: None,
            or_else: None,
        }
    }

    /// The SMF that the SCP finds for `session` (#2931): `wanted`, and what the session needs.
    /// An `emergency` session goes to any other in its area when none serves its slice and DNN.
    fn found_by_the_scp(wanted: &Wanted, session: &SessionToServe, emergency: bool) -> Self {
        let access = (Factor::AccessType, access_type(session).to_string());
        let mut needs = criteria(session);
        needs.push(access);
        let with = |needs: &[(Factor, String)]| {
            let add = |wanted: Wanted, (factor, value): &(Factor, String)| {
                wanted.with(*factor, value.as_str())
            };
            Producer::Delegated(needs.iter().fold(wanted.clone(), add))
        };
        let producer = with(&needs);
        needs.retain(|(factor, _)| !matches!(factor, Factor::Snssais | Factor::Dnn));
        Self {
            producer,
            serves: None,
            or_else: emergency.then(|| with(&needs)),
        }
    }

    /// Where it is; `None` when the SCP finds it.
    pub fn endpoint(&self) -> Option<(String, u16)> {
        match &self.producer {
            Producer::At(host, port) => Some((host.clone(), *port)),
            Producer::Delegated(_) => None,
        }
    }
}

/// The members of an SMF `profile` that say what it serves, for `NfInstance::smf_info`.
/// `None` for a profile without them, and one of another NF type.
pub fn of_profile(profile: &Value) -> Option<Value> {
    if profile["nfType"] != "SMF" {
        return None;
    }
    let members = [
        "smfInfo",
        "smfInfoList",
        "sNssais",
        "perPlmnSnssaiList",
        "nsiList",
    ];
    let held: Map<String, Value> = members
        .iter()
        .filter_map(|name| Some((name.to_string(), profile.get(name)?.clone())))
        .collect();
    (!held.is_empty()).then_some(Value::Object(held))
}

/// The list `name` of `of`. An empty one is as an absent one: each has at least one entry
/// (TS 29.510, cardinality 1..N).
fn list<'a>(of: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
    of.get(name)?.as_array().filter(|l| !l.is_empty())
}

/// The `SmfInfo`s of a profile.
fn smf_infos(of: &Value) -> impl Iterator<Item = &Value> {
    let entries = of.get("smfInfoList").and_then(Value::as_object);
    of.get("smfInfo")
        .into_iter()
        .chain(entries.into_iter().flat_map(Map::values))
}

/// Whether `held`, an `ExtSnssai` (TS 29.571 §5.4.4.60), covers `slice`.
fn covers(held: &Value, slice: &SNssai) -> bool {
    if held["sst"].as_u64() != Some(u64::from(slice.sst)) {
        return false;
    }
    if held["wildcardSd"] == true {
        return true;
    }
    let sd = |v: &Value| u32::from_str_radix(v.as_str()?, 16).ok();
    // "ffffff" is no SD (TS 23.003 §28.4.2).
    let own = match held.get("sd").filter(|v| !v.is_null()) {
        Some(v) => sd(v).map(|sd| {
            normal(&SNssai {
                sst: slice.sst,
                sd: Some(sd),
            })
            .sd
        }),
        None => Some(None),
    };
    let wanted = normal(slice).sd;
    // A range with "ffffff" has the slice without an SD in it.
    let in_wanted = wanted.unwrap_or(0x00FF_FFFF);
    let in_range = list(held, "sdRanges").is_some_and(|ranges| {
        ranges.iter().any(|r| {
            matches!((sd(&r["start"]), sd(&r["end"])),
                         (Some(start), Some(end)) if (start..=end).contains(&in_wanted))
        })
    });
    own == Some(wanted) || in_range
}

/// Whether `info` of the profile `of` serves `dnn` in `slice` (TS 29.510 §6.1.6.2.29). An
/// entry can name the DNNs of another one (`dnnSmfInfoListId`).
fn info_serves_dnn(of: &Value, info: &Value, slice: &SNssai, dnn: Option<&str>) -> bool {
    let Some(entries) = list(info, "sNssaiSmfInfoList") else {
        return true;
    };
    let dnns = |entry: &'_ Value| -> Option<Vec<String>> {
        let names = |of: &Value| {
            let items = list(of, "dnnSmfInfoList")?.iter();
            Some(
                items
                    .filter_map(|i| Some(i["dnn"].as_str()?.to_string()))
                    .collect(),
            )
        };
        names(entry).or_else(|| {
            let id = entry.get("dnnSmfInfoListId")?;
            smf_infos(of)
                .filter_map(|info| list(info, "sNssaiSmfInfoList"))
                .flatten()
                .filter(|other| other.get("dnnSmfInfoListId") == Some(id))
                .find_map(names)
        })
    };
    entries.iter().any(|entry| {
        covers(&entry["sNssai"], slice)
            && dnn.is_none_or(|dnn| {
                dnns(entry)
                    .is_none_or(|names| names.iter().any(|n| n == WILDCARD || same_dnn(n, dnn)))
            })
    })
}

/// Whether the slice lists of the profile itself cover the session. They count for an SMF
/// without an `SmfInfo`: else "the S-NSSAIs from the SmfInfo shall prevail" (TS 29.510
/// §6.1.6.2.12). `perPlmnSnssaiList` goes before `sNssais` (§6.1.6.2.2).
fn profile_covers(of: &Value, session: &SessionToServe) -> bool {
    let any = |slices: &Vec<Value>| slices.iter().any(|s| covers(s, &session.s_nssai));
    let plmn = &session.tai.plmn_id;
    let of_plmn = |entry: &&Value| {
        let id = &entry["plmnId"];
        id["mcc"] == json!(plmn.mcc()) && id["mnc"] == json!(plmn.mnc())
    };
    match list(of, "perPlmnSnssaiList") {
        Some(per_plmn) => per_plmn
            .iter()
            .filter(of_plmn)
            .filter_map(|entry| list(entry, "sNssaiList"))
            .any(any),
        None => list(of, "sNssais").is_none_or(any),
    }
}

/// The `priority` of the best `SmfInfo` that serves `session`: for one that states none "the
/// same smfInfo priority as the priority defined at NFProfile/NFService level" (TS 29.510
/// §6.1.6.2.12), which is `of_smf`. `None`: the SMF, whose profile has `of` ([`of_profile`]),
/// does not serve it. One that says nothing serves every session (§6.1.6.2.2 NOTE 12).
fn serving_priority(of: Option<&Value>, session: &SessionToServe, of_smf: u64) -> Option<u64> {
    let Some(of) = of else {
        return Some(of_smf);
    };
    if smf_infos(of).next().is_none() {
        return profile_covers(of, session).then_some(of_smf);
    }
    let access = access_type(session);
    let plmn = &session.tai.plmn_id;
    smf_infos(of)
        .filter(|info| {
            info_serves_dnn(of, info, &session.s_nssai, session.dnn.as_deref())
                && sbi_path::info_serves_tai(
                    info,
                    (&plmn.mcc(), &plmn.mnc()),
                    session.tai.tac & 0x00FF_FFFF,
                )
                && list(info, "accessType").is_none_or(|l| l.iter().any(|a| a == access))
        })
        .map(|info| info["priority"].as_u64().unwrap_or(of_smf))
        .min()
}

/// The `AccessType` (TS 29.571 §5.4.3.1) of the UE.
fn access_type(session: &SessionToServe) -> &'static str {
    match session.non_3gpp {
        true => "NON_3GPP_ACCESS",
        false => "3GPP_ACCESS",
    }
}

/// Whether an SMF with `of` in its profile serves `session`.
pub(crate) fn serves(of: Option<&Value>, session: &SessionToServe) -> bool {
    serving_priority(of, session, 0).is_some()
}

fn states_no_smf_info(smf: &NfInstance) -> bool {
    let of = smf.smf_info.as_ref();
    of.is_none_or(|of| smf_infos(of).next().is_none())
}

/// How an SMF fits the network slice instance of a session, the best one first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InstanceFit {
    /// Its profile lists the instance.
    Listed,
    /// Its profile lists none: "the NF can serve any NSI" (TS 29.510 §6.1.6.2.2, `nsiList`). Also
    /// when no instance is known for the session.
    Any,
    /// Its profile lists other ones only.
    Other,
}

fn instance_fit(of: Option<&Value>, session: &SessionToServe) -> InstanceFit {
    let listed = of.and_then(|of| list(of, "nsiList"));
    match listed {
        Some(listed) if !session.instances.is_empty() => {
            let has = |id: &String| listed.iter().any(|l| l.as_str() == Some(id.as_str()));
            match session.instances.iter().any(has) {
                true => InstanceFit::Listed,
                false => InstanceFit::Other,
            }
        }
        _ => InstanceFit::Any,
    }
}

const SERVICE: SbiServiceType = SbiServiceType::NsmfPdusession;

/// How long the NRF is asked for an SMF of the network slice instance. The session goes on
/// without one.
const INSTANCE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The first of `known`, which are in the order to take them, that serves `session`. One of its
/// network slice instance goes before the others. Then the
/// `priority` of an `SmfInfo` decides between SMFs of the same priority (TS 29.510
/// §6.1.6.2.12 NOTE 2). For an `emergency` session one whose `SmfInfo` names what it needs
/// goes before one without an `SmfInfo`.
fn best(
    known: &[NfInstance],
    session: &SessionToServe,
    emergency: bool,
) -> Option<((String, u16), InstanceFit)> {
    let ctx = global_context();
    let ranked = known.iter().filter_map(|smf| {
        let of_service = smf.find_service(SERVICE).and_then(|s| s.priority);
        let priority = of_service.unwrap_or(smf.priority);
        let of_info = serving_priority(smf.smf_info.as_ref(), session, u64::from(priority))?;
        let unstated = emergency && states_no_smf_info(smf);
        let fit = instance_fit(smf.smf_info.as_ref(), session);
        let rank = (
            ctx.instance_held_down(smf),
            unstated,
            fit,
            priority,
            of_info,
        );
        Some((rank, smf.endpoint_for(SERVICE)?))
    });
    // The first one of the lowest rank.
    let first = ranked.min_by_key(|(rank, _)| *rank);
    first.map(|((_, _, fit, _, _), at)| (at, fit))
}

/// The query parameters that say what the SMF has to serve (TS 29.510 §6.2.3.2.3.1), not
/// percent-encoded.
fn criteria(session: &SessionToServe) -> Vec<(Factor, String)> {
    let slices = json!([snssai_to_json(&session.s_nssai)]);
    let tai = crate::namf_server::tai_json(&session.tai);
    let mut query = vec![
        (Factor::Snssais, slices.to_string()),
        (Factor::Tai, tai.to_string()),
    ];
    if let Some(dnn) = &session.dnn {
        query.push((Factor::Dnn, network_identifier(dnn).to_string()));
    }
    query
}

/// [`criteria`] in the query to the NRF.
fn nrf_query(session: &SessionToServe) -> Vec<(&'static str, String)> {
    criteria(session)
        .into_iter()
        .map(|(factor, value)| (factor.name(), encode_query_value(&value)))
        .collect()
}

/// The `nsi-list` for the network slice instances of `session` (TS 29.510 §6.2.3.2.3.1), a list
/// with commas. `None` without an instance, and when an ID has a comma itself, which the NRF would
/// take for two IDs.
fn nsi_list(session: &SessionToServe) -> Option<(&'static str, String)> {
    let ids = &session.instances;
    if ids.is_empty() || ids.iter().any(|id| id.contains(',')) {
        return None;
    }
    Some(("nsi-list", encode_query_value(&ids.join(",")).to_string()))
}

/// Select the SMF of a new PDU session (TS 23.501 §6.3.2, TS 23.502 §4.3.2.2.3): a known one
/// that serves its slice, DNN and TAI, else one that the NRF finds for them.
///
/// One of the network slice instance of the session goes first (#3619). When all the known ones
/// list other instances, the NRF is asked for one, and without it the session goes to one of them.
///
/// When SMFs are known and none serves it, that is [`SbiError::NoSmfServes`], or
/// [`SbiError::NfInstanceNotFound`] when the NRF did not answer. An emergency
/// session then goes to one without an `SmfInfo`, and to any of them when there is none.
/// When none is known at all it is the configured SMF.
///
/// When the SCP does the discovery, it is one that the SCP finds, and none of this applies.
pub async fn select(session: SessionToServe, emergency: bool) -> SbiResult<SelectedSmf> {
    if let Some(wanted) = sbi_path::wanted_from_the_scp(NfType::Smf, SERVICE) {
        // The UE names the DNN. One that no header can have is none (TS 23.003 §9.1), and to
        // send it again would not help.
        let no_dnn = |dnn: &String| !dnn.bytes().all(|b| b.is_ascii_graphic());
        if session.dnn.as_ref().is_some_and(no_dnn) {
            return Err(SbiError::NoSmfServes { dnn: false });
        }
        return Ok(SelectedSmf::found_by_the_scp(&wanted, &session, emergency));
    }
    let mut known = known_smfs().await;
    let mut found = best(&known, &session, emergency);
    let mut nrf_failed = false;
    let by_instance = nsi_list(&session);
    let of_another = matches!(found, Some((_, InstanceFit::Other)));
    if of_another || (found.is_none() && by_instance.is_some()) {
        let asked = ask_nrf(&session, by_instance);
        let asked = tokio::time::timeout(INSTANCE_WAIT, asked).await;
        if let Err(e) = asked.unwrap_or_else(|_| Err("no answer in time".to_string())) {
            log::warn!("The NRF was asked for an SMF of a network slice instance: {e}");
        }
        known = known_smfs().await;
        found = best(&known, &session, emergency);
    }
    if found.is_none() {
        let asked = ask_nrf(&session, None).await;
        nrf_failed = asked
            .inspect_err(|e| log::warn!("The NRF was asked for an SMF: {e}"))
            .is_err();
        known = known_smfs().await;
        found = best(&known, &session, emergency);
    }
    if let Some((endpoint, fit)) = found {
        log_instance(&session, fit);
        return Ok(SelectedSmf {
            serves: (!emergency).then_some(session),
            ..SelectedSmf::at(endpoint)
        });
    }
    if known.is_empty() {
        // Any SMF of the NRF, else the configured one.
        let any = sbi_path::resolve_nf_endpoint_async(sbi_path::SbiServiceType::NsmfPdusession);
        let configured = any.await;
        known = known_smfs().await;
        if known.is_empty() {
            let local = |_| ("127.0.0.1".to_string(), 7777);
            return Ok(SelectedSmf::at(configured.unwrap_or_else(local)));
        }
    }
    if emergency {
        let mut unstated = known.iter().filter(|smf| states_no_smf_info(smf));
        if let Some(endpoint) = unstated.find_map(|smf| smf.endpoint_for(SERVICE)) {
            return Ok(SelectedSmf::at(endpoint));
        }
        if let Some(endpoint) = known.iter().find_map(|smf| smf.endpoint_for(SERVICE)) {
            log::warn!(
                "No SMF serves the slice and DNN of the emergency PDU session: it goes to an \
                 SMF that states others"
            );
            return Ok(SelectedSmf::at(endpoint));
        }
    }
    if nrf_failed {
        // The NRF may know one that serves it.
        return Err(SbiError::NfInstanceNotFound);
    }
    // Whether the DNN alone is what is missing. The NRF was asked for SMFs with the DNN, so
    // one that serves the slice and the TAI without it may not be known yet.
    let named_dnn = session.dnn.is_some();
    let any_dnn = SessionToServe {
        dnn: None,
        ..session
    };
    if named_dnn && best(&known, &any_dnn, false).is_none() {
        if let Err(e) = ask_nrf(&any_dnn, None).await {
            log::warn!("The NRF was asked for an SMF of the slice: {e}");
        }
        known = known_smfs().await;
    }
    Err(SbiError::NoSmfServes {
        dnn: named_dnn && best(&known, &any_dnn, false).is_some(),
    })
}

async fn known_smfs() -> Vec<NfInstance> {
    global_context().find_nf_instances_by_service(SERVICE).await
}

/// Say how the selected SMF fits the network slice instance of `session`.
fn log_instance(session: &SessionToServe, fit: InstanceFit) {
    if session.instances.is_empty() {
        return;
    }
    let slice = crate::slice_selection::shown(std::slice::from_ref(&session.s_nssai));
    let ids = &session.instances;
    match fit {
        InstanceFit::Listed => {
            log::info!("PDU session on {slice}: the SMF is one of network slice instance {ids:?}")
        }
        InstanceFit::Any => log::info!(
            "PDU session on {slice}: the SMF lists no network slice instance, so it serves {ids:?} \
             too"
        ),
        InstanceFit::Other => log::warn!(
            "PDU session on {slice}: no SMF of network slice instance {ids:?} is known or can be \
             reached, so it goes to one of another instance"
        ),
    }
}

/// Ask the NRF for the SMFs that serve `session`, with one more parameter. They are then known.
async fn ask_nrf(
    session: &SessionToServe,
    more: Option<(&'static str, String)>,
) -> Result<(), String> {
    let service = sbi_path::service_name::NSMF_PDUSESSION;
    let mut query = nrf_query(session);
    query.extend(more);
    sbi_path::amf_nrf_discover_qualified("SMF", service, &query).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const S1: SNssai = SNssai { sst: 1, sd: None };
    const S1A: SNssai = SNssai {
        sst: 1,
        sd: Some(0xA),
    };

    fn data(key: &str, infos: Value) -> Value {
        json!({ "subscribedSnssaiInfos": { key: { "dnnInfos": infos } } })
    }

    fn some(dnn: &str) -> Result<Option<String>, String> {
        Ok(Some(dnn.to_string()))
    }

    fn of_a_ue(dnn: Option<&str>, non_3gpp: bool) -> SessionToServe {
        SessionToServe {
            s_nssai: S1A,
            dnn: dnn.map(str::to_string),
            tai: Tai5gs {
                plmn_id: crate::context::PlmnId::new("999", "70"),
                tac: 0x10,
            },
            non_3gpp,
            instances: Vec::new(),
        }
    }

    /// #2931: without the SCP's discovery the query is what it was before that existed.
    #[test]
    fn the_query_to_the_nrf_is_the_same_as_before_2931() {
        let slices = "%5B%7B%22sst%22%3A1%2C%22sd%22%3A%2200000a%22%7D%5D";
        let tai = "%7B%22plmnId%22%3A%7B%22mcc%22%3A%22999%22%2C%22mnc%22%3A%2270%22%7D%2C\
                   %22tac%22%3A%22000010%22%7D";
        let query = nrf_query(&of_a_ue(Some("a b.mnc070.mcc999.gprs"), true));
        let expected = [("snssais", slices), ("tai", tai), ("dnn", "a%20b")];
        assert_eq!(query, expected.map(|(name, v)| (name, v.to_string())));
        assert_eq!(nrf_query(&of_a_ue(None, false)).len(), 2);
    }

    /// #2931: what the SCP is told of the session, and that only an emergency session goes to an
    /// SMF of another slice and DNN.
    #[test]
    fn the_scp_is_told_what_the_session_needs_2931() {
        let any = Wanted::new(NfType::Smf, SERVICE);
        let slices = r#"[{"sst":1,"sd":"00000a"}]"#;
        let tai = r#"{"plmnId":{"mcc":"999","mnc":"70"},"tac":"000010"}"#;
        for (non_3gpp, access) in [(false, "3GPP_ACCESS"), (true, "NON_3GPP_ACCESS")] {
            let there = any
                .clone()
                .with(Factor::Tai, tai)
                .with(Factor::AccessType, access);
            let serves = there.clone().with(Factor::Snssais, slices);
            for (dnn, producer) in [
                (None, serves.clone()),
                (Some("ims"), serves.with(Factor::Dnn, "ims")),
            ] {
                let producer = Producer::Delegated(producer);
                for (emergency, or_else) in [
                    (false, None),
                    (true, Some(Producer::Delegated(there.clone()))),
                ] {
                    let session = of_a_ue(dnn, non_3gpp);
                    let smf = SelectedSmf::found_by_the_scp(&any, &session, emergency);
                    assert_eq!((&smf.producer, &smf.or_else), (&producer, &or_else));
                    assert_eq!(smf.endpoint(), None);
                }
            }
        }
    }

    /// TS 23.501 §5.6.1: the default DNN of the slice, else the configured one.
    #[test]
    fn a_request_without_a_dnn_gets_the_default_one() {
        let configured = [ConfiguredDnn {
            s_nssai: S1,
            dnn: "ims".to_string(),
        }];
        let two = data(
            "01",
            json!([{ "dnn": "ims" }, { "dnn": "xr", "defaultDnnIndicator": true }]),
        );
        assert_eq!(
            determine_dnn(Some(&two), &S1, None, &configured),
            some("xr")
        );
        // None is flagged, or the flag is on the wildcard DNN, which is no default DNN.
        let none = data(
            "01",
            json!([{ "dnn": "ims", "defaultDnnIndicator": false }]),
        );
        let wildcard = data("01", json!([{ "dnn": "*", "defaultDnnIndicator": true }]));
        for data in [&none, &wildcard] {
            assert_eq!(
                determine_dnn(Some(data), &S1, None, &configured),
                some("ims")
            );
            assert_eq!(determine_dnn(Some(data), &S1, None, &[]), Ok(None));
        }
        // Another slice has no DNN configured.
        let other = data("01-00000a", json!([{ "dnn": "ims" }]));
        assert_eq!(
            determine_dnn(Some(&other), &S1A, None, &configured),
            Ok(None)
        );
        // The configured one is not subscribed.
        let xr = data("01", json!([{ "dnn": "xr" }]));
        assert_eq!(
            determine_dnn(Some(&xr), &S1, None, &configured),
            Err("ims".to_string())
        );
    }

    /// TS 24.501 §5.4.5.3.1: refused when neither the DNN nor the wildcard DNN is subscribed
    /// for the slice.
    #[test]
    fn a_dnn_that_is_not_subscribed_is_refused() {
        let xr = data("01", json!([{ "dnn": "xr" }]));
        for dnn in ["xr", "XR", "xr.mnc001.mcc001.gprs"] {
            assert_eq!(determine_dnn(Some(&xr), &S1, Some(dnn), &[]), some(dnn));
        }
        for dnn in ["ims", "xr.example", "xr.mnc001.gprs", ""] {
            assert_eq!(
                determine_dnn(Some(&xr), &S1, Some(dnn), &[]),
                Err(dnn.to_string())
            );
        }
        let any = data("01", json!([{ "dnn": "xr" }, { "dnn": "*" }]));
        assert_eq!(
            determine_dnn(Some(&any), &S1, Some("ims"), &[]),
            some("ims")
        );
        // An entry without a DNN allows nothing.
        let empty = data("01", json!([{}]));
        assert!(determine_dnn(Some(&empty), &S1, Some("ims"), &[]).is_err());
    }

    /// The entry of the slice is used, with the SD in either case, else that of its SST.
    #[test]
    fn the_slice_has_its_own_dnns() {
        let both = json!({ "subscribedSnssaiInfos": {
            "01": { "dnnInfos": [{ "dnn": "ims" }] },
            "01-00000A": { "dnnInfos": [{ "dnn": "xr" }] },
        }});
        assert!(determine_dnn(Some(&both), &S1A, Some("ims"), &[]).is_err());
        assert_eq!(
            determine_dnn(Some(&both), &S1A, Some("xr"), &[]),
            some("xr")
        );
        assert_eq!(
            determine_dnn(Some(&both), &S1, Some("ims"), &[]),
            some("ims")
        );
        let other = SNssai {
            sst: 1,
            sd: Some(0xB),
        };
        assert_eq!(
            determine_dnn(Some(&both), &other, Some("ims"), &[]),
            some("ims")
        );
    }

    /// Without data for the slice the SMF decides, on the DNN the UE named.
    #[test]
    fn nothing_is_refused_without_data() {
        let other = data("02", json!([{ "dnn": "xr" }]));
        let no_list = json!({ "subscribedSnssaiInfos": { "01": {} } });
        for data in [None, Some(&json!({})), Some(&other), Some(&no_list)] {
            assert_eq!(determine_dnn(data, &S1, Some("ims"), &[]), some("ims"));
            assert_eq!(determine_dnn(data, &S1, None, &[]), Ok(None));
        }
    }

    /// Whether an SMF with `profile` serves the DNN "ims" in `S1A` for a UE in TAC 0x10 of
    /// 999-70.
    fn serves_it(profile: Value) -> bool {
        priority_of(profile, 0).is_some()
    }

    fn priority_of(mut profile: Value, of_smf: u64) -> Option<u64> {
        profile["nfType"] = json!("SMF");
        let session = SessionToServe {
            s_nssai: S1A,
            dnn: Some("ims".to_string()),
            tai: Tai5gs {
                plmn_id: crate::context::PlmnId::new("999", "70"),
                tac: 0x10,
            },
            non_3gpp: false,
            instances: Vec::new(),
        };
        serving_priority(of_profile(&profile).as_ref(), &session, of_smf)
    }

    /// #3619, TS 29.510 §6.1.6.2.2: the `nsiList` of the profile is compared with the instances
    /// of the session. Without one the SMF serves any.
    #[test]
    fn an_smf_fits_the_instances_that_its_profile_lists() {
        use InstanceFit::{Any, Listed, Other};
        let mut session = of_a_ue(None, false);
        for (of, wanted, fit) in [
            (json!({ "nsiList": ["a", "b"] }), &["b"][..], Listed),
            (json!({ "nsiList": ["a"] }), &["b", "a"], Listed),
            (
                json!({ "nsiList": ["Slice A, 1"] }),
                &["Slice A, 1"],
                Listed,
            ),
            (json!({ "nsiList": ["a"] }), &["A"], Other),
            (json!({ "nsiList": [1, null] }), &["1"], Other),
            (json!({ "nsiList": [] }), &["a"], Any),
            (json!({ "sNssais": [{ "sst": 1 }] }), &["a"], Any),
            (json!({ "nsiList": ["a"] }), &[], Any),
        ] {
            session.instances = wanted.iter().map(|id| id.to_string()).collect();
            let mut profile = of.clone();
            profile["nfType"] = json!("SMF");
            let of = of_profile(&profile);
            assert_eq!(
                instance_fit(of.as_ref(), &session),
                fit,
                "{profile} {wanted:?}"
            );
        }
        session.instances = vec!["a".to_string()];
        assert_eq!(instance_fit(None, &session), Any);
    }

    /// #3619: the parameter for the NRF, which splits it at the commas.
    #[test]
    fn the_nrf_is_not_asked_for_an_instance_with_a_comma() {
        let mut session = of_a_ue(None, false);
        for (ids, wanted) in [
            (&[][..], None),
            (&["a"], Some("a")),
            (&["a b", "c"], Some("a%20b%2Cc")),
            (&["Slice A, instance 1"], None),
            (&["a", "b,c"], None),
        ] {
            session.instances = ids.iter().map(|id| id.to_string()).collect();
            let wanted = wanted.map(|v| ("nsi-list", v.to_string()));
            assert_eq!(nsi_list(&session), wanted, "{ids:?}");
        }
    }

    /// TS 29.510 §6.1.6.2.12, §6.1.6.2.29: what is absent is no limit.
    #[test]
    fn an_smf_serves_what_its_profile_says_2813() {
        let slice =
            |snssai: Value, dnns: Value| json!([{ "sNssai": snssai, "dnnSmfInfoList": dnns }]);
        let own = json!({ "sst": 1, "sd": "00000A" });
        let ims = json!([{ "dnn": "internet" }, { "dnn": "IMS" }]);
        let list = slice(own.clone(), ims.clone());
        for (snssai, dnns, expected) in [
            (own.clone(), ims.clone(), true),
            (own.clone(), json!([{ "dnn": "*" }]), true),
            (
                own.clone(),
                json!([{ "dnn": "ims.mnc070.mcc999.gprs" }]),
                true,
            ),
            (own.clone(), json!([{ "dnn": "internet" }]), false),
            (json!({ "sst": 1, "wildcardSd": true }), ims.clone(), true),
            (
                json!({ "sst": 1, "sdRanges": [{ "start": "000001", "end": "00000A" }] }),
                ims.clone(),
                true,
            ),
            (
                json!({ "sst": 1, "sdRanges": [{ "start": "00000B", "end": "00000F" }] }),
                ims.clone(),
                false,
            ),
            (
                json!({ "sst": 1, "sd": "ffffff", "wildcardSd": true }),
                ims.clone(),
                true,
            ),
            // No SD is a slice of its own.
            (json!({ "sst": 1 }), ims.clone(), false),
            (json!({ "sst": 2, "sd": "00000A" }), ims.clone(), false),
            (json!({ "sst": 1, "sd": "xyz" }), ims.clone(), false),
        ] {
            let info = json!({ "sNssaiSmfInfoList": slice(snssai.clone(), dnns.clone()) });
            let what = format!("{snssai} {dnns}");
            assert_eq!(serves_it(json!({ "smfInfo": info })), expected, "{what}");
            let map = json!({ "smfInfoList": { "a": info } });
            assert_eq!(serves_it(map), expected, "{what}, in the map");
        }

        let plmn = json!({ "mcc": "999", "mnc": "70" });
        let other = json!({ "mcc": "999", "mnc": "71" });
        for (limit, expected) in [
            (
                json!({ "taiList": [{ "plmnId": plmn, "tac": "000010" }] }),
                true,
            ),
            (
                json!({ "taiList": [{ "plmnId": plmn, "tac": "000011" }] }),
                false,
            ),
            (
                json!({ "taiList": [{ "plmnId": other, "tac": "000010" }] }),
                false,
            ),
            (
                json!({ "taiRangeList": [{ "plmnId": plmn,
                    "tacRangeList": [{ "start": "000001", "end": "000010" }] }] }),
                true,
            ),
            (json!({ "accessType": ["3GPP_ACCESS"] }), true),
            (json!({ "accessType": ["NON_3GPP_ACCESS"] }), false),
            // An empty list is as an absent one.
            (json!({ "taiList": [], "accessType": [] }), true),
            (
                json!({ "taiList": [],
                    "taiRangeList": [{ "plmnId": other,
                        "tacRangeList": [{ "start": "000001", "end": "000010" }] }] }),
                false,
            ),
        ] {
            let mut info = limit.clone();
            info["sNssaiSmfInfoList"] = list.clone();
            assert_eq!(serves_it(json!({ "smfInfo": info })), expected, "{limit}");
        }

        // One SmfInfo has to serve it all.
        let split = json!({ "smfInfoList": {
            "a": { "sNssaiSmfInfoList": list, "taiList": [{ "plmnId": plmn, "tac": "000099" }] },
            "b": { "sNssaiSmfInfoList": slice(json!({ "sst": 2 }), ims.clone()) },
        }});
        assert!(!serves_it(split));

        // The best priority counts, and that of the SMF for an entry without one.
        let first = json!({ "sNssaiSmfInfoList": list, "priority": 7 });
        let second = json!({ "sNssaiSmfInfoList": list });
        let both = json!({ "smfInfo": first, "smfInfoList": { "a": second } });
        assert_eq!(priority_of(both.clone(), 5), Some(5));
        assert_eq!(priority_of(both, 9), Some(7));

        // DNNs that another entry has.
        let by_id = |id: u8| {
            json!({ "smfInfo": { "sNssaiSmfInfoList": [
                { "sNssai": { "sst": 7 }, "dnnSmfInfoList": ims, "dnnSmfInfoListId": 1 },
                { "sNssai": { "sst": 8 }, "dnnSmfInfoList": [{ "dnn": "x" }],
                  "dnnSmfInfoListId": 2 },
                { "sNssai": own, "dnnSmfInfoListId": id },
            ]}})
        };
        assert!(serves_it(by_id(1)) && !serves_it(by_id(2)));
    }

    /// "ffffff" in a range is the slice without an SD (TS 29.571 §5.4.4.66 NOTE 2).
    #[test]
    fn a_range_can_cover_the_slice_without_an_sd_2813() {
        let range = |end: &str| json!({ "sst": 1, "sd": "000001", "sdRanges": [{ "start": "000001", "end": end }] });
        let no_sd = SNssai { sst: 1, sd: None };
        assert!(covers(&range("FFFFFF"), &no_sd));
        assert!(!covers(&range("FFFFFE"), &no_sd));
        assert!(covers(&json!({ "sst": 1, "sd": "ffffff" }), &no_sd));
    }

    /// Without an `SmfInfo` the slices of the profile count, and with none it serves any.
    #[test]
    fn the_slices_of_the_profile_count_without_an_smf_info_2813() {
        let here = json!({ "mcc": "999", "mnc": "70" });
        let there = json!({ "mcc": "999", "mnc": "71" });
        let own = json!([{ "sst": 1, "sd": "00000A" }]);
        let other = json!([{ "sst": 3 }]);
        let info = json!({ "sNssaiSmfInfoList": [{ "sNssai": own[0],
            "dnnSmfInfoList": [{ "dnn": "*" }] }] });
        for (profile, expected) in [
            (json!({}), true),
            (json!({ "sNssais": own }), true),
            (json!({ "sNssais": other }), false),
            (json!({ "sNssais": other, "smfInfo": info }), true),
            (
                json!({ "sNssais": own,
                    "perPlmnSnssaiList": [{ "plmnId": here, "sNssaiList": other }] }),
                false,
            ),
            (
                json!({ "perPlmnSnssaiList": [{ "plmnId": there, "sNssaiList": own }] }),
                false,
            ),
            (
                json!({ "perPlmnSnssaiList": [{ "plmnId": here, "sNssaiList": own }] }),
                true,
            ),
        ] {
            assert_eq!(serves_it(profile.clone()), expected, "{profile}");
        }
    }
}
