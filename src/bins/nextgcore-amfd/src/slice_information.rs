//! What the NSSF says about the slices of a UE beside which of them are allowed: the Network
//! Slice AS Groups (NSAG, TS 23.501 §5.15.14, TS 24.501 §4.6.2.2, #3393), and the Network Slice
//! instances (NSI, TS 23.501 §5.15.5.2.1, #3619).

use bytes::{BufMut as _, BytesMut};
use serde_json::Value;

use crate::configured_nssai::ConfiguredNssai;
use crate::context::{AmfUe, PlmnId, SNssai, Tai5gs};
use crate::slice_selection::{normal, snssai_from_json};

/// The most entries of the NSAG information IE, and the most of them that have a TAI list
/// (TS 24.501 §9.11.3.87).
const MAX_GROUPS: usize = 32;
const MAX_GROUPS_WITH_TAIS: usize = 4;

/// The most TAIs of a 5GS tracking area identity list (TS 24.501 §9.11.3.9).
const MAX_TAIS: usize = 16;

/// The most S-NSSAIs of a group: they are of the Configured NSSAI.
const MAX_SLICES: usize = 16;

/// The IEI of the NSAG information in a REGISTRATION ACCEPT, and in a CONFIGURATION UPDATE
/// COMMAND (TS 24.501 Tables 8.2.7.1.1 and 8.2.19.1.1).
const ACCEPT_IEI: u8 = 0x7C;
const UPDATE_IEI: u8 = 0x73;

/// The priority of a group that `amf.slice_group_priority` does not name: the lowest, so that
/// the ones that it names go first.
const LOWEST_PRIORITY: u8 = 255;

/// `amf.slice_group_priority`: the NSAG ID and its priority, 0 the highest.
pub type Priorities = std::collections::HashMap<u8, u8>;

/// A Network Slice AS Group.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SliceGroup {
    id: u8,
    slices: Vec<SNssai>,
    /// The tracking areas it is valid in. Empty: the whole PLMN.
    tais: Vec<Tai5gs>,
}

/// A Network Slice instance that the NSSF selected for an S-NSSAI (`NsiInformation`, TS 29.531
/// §6.1.6.2.7).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SliceInstance {
    pub s_nssai: SNssai,
    /// `nsiId`.
    pub id: Option<String>,
    /// `nrfId`, the NRF to discover the NFs of the instance at. `None` when another AMF gave the
    /// ID: the UE context has no place for it.
    pub nrf: Option<String>,
}

impl SliceInstance {
    /// Those of an `AllowedSnssai` (§6.1.6.2.5).
    pub(crate) fn of_allowed(entry: &Value) -> Vec<Self> {
        let Some(s_nssai) = snssai_from_json(&entry["allowedSnssai"]) else {
            return Vec::new();
        };
        let list = entry["nsiInformationList"].as_array();
        let text = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
        list.into_iter()
            .flatten()
            .map(|info| Self {
                s_nssai: s_nssai.clone(),
                id: text(&info["nsiId"]),
                nrf: text(&info["nrfId"]),
            })
            .filter(|one| one.id.is_some() || one.nrf.is_some())
            .collect()
    }

    /// The `NsiInformation`. `None` without an NRF, which it has to have.
    pub(crate) fn to_json(&self) -> Option<Value> {
        let mut info = serde_json::json!({ "nrfId": self.nrf.as_ref()? });
        if let Some(id) = &self.id {
            info["nsiId"] = id.as_str().into();
        }
        Some(info)
    }
}

/// The last answer of the NSSF for a UE. It stays when a later question has no answer.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SliceInformation {
    /// The tracking area that the NSSF was asked about.
    asked_in: Tai5gs,
    /// The groups the UE was told, or is to be told next.
    groups: Vec<SliceGroup>,
    /// The next REGISTRATION ACCEPT has the groups.
    #[serde(skip)]
    due: bool,
    /// Absent in a record written before they were kept.
    #[serde(default)]
    instances: Vec<SliceInstance>,
}

/// Whether `ue` supports the groups. They are given over 3GPP access only (TS 24.501
/// §5.5.1.2.4).
pub(crate) fn knows_groups(ue: &AmfUe) -> bool {
    ue.gmm_capability.nsag && matches!(ue.access_type, 0 | 1)
}

/// Whether `ue` was told groups.
pub(crate) fn has_groups(ue: &AmfUe) -> bool {
    let held = ue.slice_information.as_ref();
    held.is_some_and(|held| !held.groups.is_empty())
}

/// The IDs of the network slice instances that the NSSF selected for `slice` of `ue`.
pub(crate) fn instance_ids(ue: &AmfUe, slice: &SNssai) -> Vec<String> {
    of_instances(ue, slice, |one| one.id.clone())
}

/// The NRFs to discover the NFs of these instances at, as the NSSF names them.
pub(crate) fn instance_nrfs(ue: &AmfUe, slice: &SNssai) -> Vec<String> {
    of_instances(ue, slice, |one| one.nrf.clone())
}

/// What `get` finds in the instances for `slice` of `ue`, each once.
fn of_instances(
    ue: &AmfUe,
    slice: &SNssai,
    get: impl Fn(&SliceInstance) -> Option<String>,
) -> Vec<String> {
    let mut all = Vec::new();
    let held = ue.slice_information.iter().flat_map(|held| &held.instances);
    for one in held.filter(|one| normal(&one.s_nssai) == normal(slice)) {
        all.extend(get(one).filter(|v| !all.contains(v)));
    }
    all
}

/// The `nsInstanceList` of the UE context (TS 29.518 Table 6.1.6.2.34-1): the IDs for the slices
/// that `ue` is allowed.
pub(crate) fn for_another_amf(ue: &AmfUe) -> Vec<String> {
    let mut ids = Vec::new();
    for id in ue.allowed_nssai.iter().flat_map(|s| instance_ids(ue, s)) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// Take the `nsInstanceList` of an `MmContext` over to `ue`. The list does not say which slice an
/// ID is for, so it is of use only when the UE is allowed one slice.
pub(crate) fn take_over(ue: &mut AmfUe, mm_context: &Value) {
    let list = |name: &str| mm_context[name].as_array().map(Vec::as_slice);
    let Some([slice]) = list("allowedNssai") else {
        return;
    };
    let Some(s_nssai) = snssai_from_json(slice) else {
        return;
    };
    let ids = list("nsInstanceList").unwrap_or_default().iter();
    let instances: Vec<SliceInstance> = ids
        .filter_map(|id| id.as_str().filter(|id| !id.is_empty()))
        .map(|id| SliceInstance {
            s_nssai: s_nssai.clone(),
            id: Some(id.to_string()),
            nrf: None,
        })
        .collect();
    if !instances.is_empty() {
        ue.slice_information.get_or_insert_default().instances = instances;
    }
}

/// Whether the NSSF has not answered yet for the tracking area `ue` is in.
pub(crate) fn is_in_a_new_area(ue: &AmfUe) -> bool {
    let held = ue.slice_information.as_ref();
    held.is_none_or(|held| held.asked_in != ue.nr_tai)
}

impl SliceInformation {
    /// Of an answer with `nsag_infos` (TS 29.531 §6.1.6.2.14) for `ue`, whose Configured NSSAI
    /// is `configured`.
    pub(crate) fn of(ue: &AmfUe, nsag_infos: &[Value], configured: &[SNssai]) -> Box<Self> {
        let mut groups: Vec<SliceGroup> = Vec::new();
        if knows_groups(ue) {
            for group in nsag_infos
                .iter()
                .flat_map(|info| groups_of(info, &ue.nr_tai, configured))
            {
                if !groups.contains(&group) {
                    groups.push(group);
                }
            }
        }
        Box::new(Self {
            asked_in: ue.nr_tai.clone(),
            groups,
            due: false,
            instances: Vec::new(),
        })
    }

    /// What `ue` has, for an answer that says nothing about the groups.
    pub(crate) fn as_held(ue: &AmfUe) -> Box<Self> {
        ue.slice_information.clone().unwrap_or_default()
    }

    pub(crate) fn with_instances(mut self: Box<Self>, instances: &[SliceInstance]) -> Box<Self> {
        self.instances = instances.to_vec();
        self
    }

    pub(crate) fn has_groups(&self) -> bool {
        !self.groups.is_empty()
    }
}

/// Put the `new` information on the record of `ue`. `None`: there is no answer, and the UE
/// keeps what it has.
///
/// The UE is told groups that are new, and in an initial registration in any case: it "needs
/// not to store" them when it is deregistered (TS 24.501 §4.6.2.2).
pub(crate) fn put(ue: &mut AmfUe, new: Option<Box<SliceInformation>>) {
    let is_initial = ue.registration_type == crate::gmm_build::registration_type::INITIAL;
    let before = ue.slice_information.take();
    let mut now = match (new, before.as_ref()) {
        (Some(mut new), before) => {
            new.due = before.is_none_or(|before| before.due || before.groups != new.groups);
            new
        }
        (None, Some(before)) => before.clone(),
        (None, None) => return,
    };
    now.due |= is_initial;
    ue.slice_information = Some(now);
}

/// Put the `new` information on the record of a registered `ue`. Whether it has other groups now.
pub(crate) fn renew(ue: &mut AmfUe, mut new: Box<SliceInformation>) -> bool {
    let before = ue.slice_information.take().unwrap_or_default();
    let has_all = |a: &[SliceGroup], b: &[SliceGroup]| b.iter().all(|group| a.contains(group));
    let is_same = has_all(&before.groups, &new.groups) && has_all(&new.groups, &before.groups);
    new.due = before.due || !is_same;
    ue.slice_information = Some(new);
    !is_same
}

/// The groups of one `NsagInfo`, one for each NSAG ID. None when it has no slice of
/// `configured`, is not valid where the UE is, or is malformed.
fn groups_of(info: &Value, here: &Tai5gs, configured: &[SNssai]) -> Vec<SliceGroup> {
    let list = |name: &str| info[name].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut slices: Vec<SNssai> = Vec::new();
    for s in list("snssaiList").iter().filter_map(snssai_from_json) {
        if configured.iter().any(|c| normal(c) == s) && !slices.contains(&s) {
            slices.push(s);
        }
    }
    slices.truncate(MAX_SLICES);
    // The IE has no place for a range (`taiRangeList`). The tracking area the UE is in is its
    // registration area, and the UE updates its registration when it leaves it.
    let (mcc, mnc) = (here.plmn_id.mcc(), here.plmn_id.mnc());
    if slices.is_empty() || !crate::sbi_path::info_serves_tai(info, (&mcc, &mnc), here.tac) {
        return Vec::new();
    }
    let everywhere = list("taiList").is_empty() && list("taiRangeList").is_empty();
    let mut tais = Vec::new();
    if !everywhere {
        tais.push(here.clone());
        for tai in list("taiList").iter().filter_map(tai_from_json) {
            if !tais.contains(&tai) {
                tais.push(tai);
            }
        }
        tais.truncate(MAX_TAIS);
    }
    let ids = list("nsagIds").iter().filter_map(Value::as_u64);
    ids.filter_map(|id| u8::try_from(id).ok())
        .map(|id| SliceGroup {
            id,
            slices: slices.clone(),
            tais: tais.clone(),
        })
        .collect()
}

fn tai_from_json(tai: &Value) -> Option<Tai5gs> {
    let digits = |name: &str, most: usize| {
        let s = tai["plmnId"][name].as_str()?;
        let is_one = (3..=most).contains(&s.len()) || (name == "mnc" && s.len() == 2);
        (is_one && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
    };
    Some(Tai5gs {
        plmn_id: PlmnId::new(digits("mcc", 3)?, digits("mnc", 3)?),
        tac: crate::sbi_path::parse_tac(tai.get("tac"))?,
    })
}

/// The NSAG information IE for the next REGISTRATION ACCEPT of `ue`. It goes behind the NSSRG
/// information (TS 24.501 Table 8.2.7.1.1).
///
/// The UE deletes its groups when it gets a new Configured NSSAI without them (§4.6.2.2 a1)):
/// so they go with each one. `None` when there is nothing to tell.
pub(crate) fn accept_ie(ue: &AmfUe, priorities: &Priorities) -> Option<Vec<u8>> {
    let held = ue.slice_information.as_ref()?;
    let configured = ue.configured_nssai.as_deref();
    if !knows_groups(ue) || !(held.due || configured.is_some()) {
        return None;
    }
    information_ie(ACCEPT_IEI, &groups_in(held, configured), priorities)
}

/// The groups of the UE, with the slices that are in its new Configured NSSAI only.
fn groups_in(held: &SliceInformation, configured: Option<&ConfiguredNssai>) -> Vec<SliceGroup> {
    let mut groups = held.groups.clone();
    if let Some(configured) = configured {
        for group in &mut groups {
            group.slices.retain(|s| configured.has(s));
        }
        groups.retain(|group| !group.slices.is_empty());
    }
    groups
}

/// The NSAG information IE for a CONFIGURATION UPDATE COMMAND, the last one of it. The UE
/// replaces the groups it has (§4.6.2.2). `None` when `ue` has none. `configured` is the new
/// Configured NSSAI in the same command.
pub(crate) fn update_ie(
    ue: &AmfUe,
    configured: Option<&ConfiguredNssai>,
    priorities: &Priorities,
) -> Option<Vec<u8>> {
    let held = ue.slice_information.as_ref().filter(|_| knows_groups(ue))?;
    information_ie(UPDATE_IEI, &groups_in(held, configured), priorities)
}

fn information_ie(iei: u8, groups: &[SliceGroup], priorities: &Priorities) -> Option<Vec<u8>> {
    let value = nsag_information(groups, priorities);
    let length = u16::try_from(value.len()).ok().filter(|n| *n > 0)?;
    Some([&[iei], &length.to_be_bytes()[..], &value].concat())
}

/// The UE has the groups, or the REGISTRATION ACCEPT with them is made.
pub(crate) fn told(ue: &mut AmfUe) {
    if let Some(held) = ue.slice_information.as_mut() {
        held.due = false;
    }
}

/// The value of the NSAG information IE. When there is no room for all `groups`, the ones with
/// the lowest priority are left out.
fn nsag_information(groups: &[SliceGroup], priorities: &Priorities) -> Vec<u8> {
    let priority = |group: &SliceGroup| *priorities.get(&group.id).unwrap_or(&LOWEST_PRIORITY);
    let mut groups: Vec<&SliceGroup> = groups.iter().collect();
    groups.sort_by_key(|group| priority(group));
    let mut with_tais = 0;
    let (mut told, mut left_out) = (Vec::new(), Vec::new());
    for group in groups {
        let has_tais = !group.tais.is_empty();
        if told.len() == MAX_GROUPS || (has_tais && with_tais == MAX_GROUPS_WITH_TAIS) {
            left_out.push(group.id);
            continue;
        }
        with_tais += usize::from(has_tais);
        told.push(group);
    }
    if !left_out.is_empty() {
        log::warn!(
            "The NSAG information has no room for the slice groups {left_out:?}: at most \
             {MAX_GROUPS}, and {MAX_GROUPS_WITH_TAIS} with tracking areas (TS 24.501 §9.11.3.87). \
             amf.slice_group_priority decides which ones the UE gets"
        );
    }
    let mut value = BytesMut::new();
    for group in told {
        let mut slices = BytesMut::new();
        for s in &group.slices {
            let own = normal(s);
            nextgcore_nas::common::types::SNssai {
                sst: own.sst,
                sd: own
                    .sd
                    .map(|sd| [(sd >> 16) as u8, (sd >> 8) as u8, sd as u8]),
                mapped_hplmn_sst: None,
                mapped_hplmn_sd: None,
            }
            .encode(&mut slices);
        }
        let mut entry = BytesMut::new();
        entry.put_u8(group.id);
        entry.put_u8(slices.len() as u8);
        entry.put_slice(&slices);
        entry.put_u8(priority(group));
        if !group.tais.is_empty() {
            crate::gmm_build::tai_list(&group.tais).encode(&mut entry);
        }
        // At most 3 + 16 * 5 + 1 + 16 * 7 octets.
        value.put_u8(entry.len() as u8);
        value.put_slice(&entry);
    }
    value.to_vec()
}

#[cfg(test)]
#[path = "slice_information_tests.rs"]
mod tests;
