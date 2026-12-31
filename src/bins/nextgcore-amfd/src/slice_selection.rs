//! The slices of a UE (TS 23.501 §5.15.5.2.1, TS 24.501 §5.5.1.2.4 and §5.4.5.2):
//! - which S-NSSAIs of a registration are allowed and which are rejected ([`select`]);
//! - which of them share a Network Slice Simultaneous Registration Group (`CommonGroup`);
//! - the NSSF query for a slice this AMF does not serve ([`ask_nssf`]);
//! - the S-NSSAI of a PDU session ([`session_slice`]).

use crate::configured_nssai::{ConfiguredNssai, ConfiguredSlice};
use crate::context::{AmfUe, PlmnId, SNssai};
use crate::sbi_path::{SbiError, SbiResult};
use crate::slice_mapping::MappedSlice;

/// The most S-NSSAIs an Allowed NSSAI, and a Requested NSSAI, has (TS 24.501 §9.11.3.37).
pub const MAX_ALLOWED: usize = 8;

/// The SD value that stands for "no SD value associated with the SST" (TS 23.003 §28.4.2).
const NO_SD: u32 = 0xFF_FFFF;

/// `s`, with no SD where its SD says there is none.
pub fn normal(s: &SNssai) -> SNssai {
    SNssai {
        sst: s.sst,
        sd: s.sd.filter(|sd| *sd != NO_SD),
    }
}

/// Whether `s` is in `list`.
pub(crate) fn holds(list: &[SNssai], s: &SNssai) -> bool {
    list.iter().any(|x| normal(x) == normal(s))
}

/// Whether `a` and `b` name the same slices, in any order.
pub fn same_slices(a: &[SNssai], b: &[SNssai]) -> bool {
    a.iter().all(|s| holds(b, s)) && b.iter().all(|s| holds(a, s))
}

/// Whether a PDU session on `slice` goes on after a registration update that asked for
/// `requested` and was given `allowed`. TS 23.501 §5.15.5.2.2: one on a slice that was not
/// requested, or is no longer available, is released.
pub fn session_goes_on(slice: &SNssai, requested: &[SNssai], allowed: &[SNssai]) -> bool {
    holds(requested, slice) && holds(allowed, slice)
}

/// `list` for a log: `1, 2/00000a`.
pub fn shown(list: &[SNssai]) -> String {
    let one = |s: &SNssai| match normal(s).sd {
        Some(sd) => format!("{}/{sd:06x}", s.sst),
        None => s.sst.to_string(),
    };
    list.iter().map(one).collect::<Vec<_>>().join(", ")
}

/// The value part of an S-NSSAI IE (TS 24.501 §9.11.2.8): the S-NSSAI, and the mapped HPLMN
/// S-NSSAI when it has one. `None` for a length the table does not have.
pub fn parse_snssai_value(value: &[u8]) -> Option<(SNssai, Option<SNssai>)> {
    let one = |sst: u8, sd: Option<&[u8]>| {
        let sd = sd.map(|sd| sd.iter().fold(0, |all, octet| all << 8 | u32::from(*octet)));
        normal(&SNssai { sst, sd })
    };
    Some(match *value {
        [sst] => (one(sst, None), None),
        [sst, home] => (one(sst, None), Some(one(home, None))),
        [sst, ref sd @ ..] if sd.len() == 3 => (one(sst, Some(sd)), None),
        [sst, ref sd @ .., home] if sd.len() == 3 => (one(sst, Some(sd)), Some(one(home, None))),
        [sst, a, b, c, home, ref home_sd @ ..] if home_sd.len() == 3 => {
            (one(sst, Some(&[a, b, c])), Some(one(home, Some(home_sd))))
        }
        _ => return None,
    })
}

/// A Subscribed S-NSSAI (TS 23.501 §5.15.3).
#[derive(Debug, Clone, PartialEq)]
pub struct Subscribed {
    pub s_nssai: SNssai,
    /// It is marked as default.
    pub default: bool,
    /// Its Network Slice Simultaneous Registration Groups (NSSRG, TS 23.501 §5.15.12).
    pub groups: Vec<String>,
}

/// What a TS 29.503 `Nssai` says: the slices a UE is subscribed to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Subscription {
    pub slices: Vec<Subscribed>,
    /// A UE that does not support the groups is configured with every subscribed slice all
    /// the same (`suppressNssrgInd`).
    pub suppress_groups: bool,
    /// The UDM has a list of slices and none is in it (#3974): the UE may use none. Without
    /// a list it may use those of the PLMN.
    pub has_none: bool,
}

impl Subscription {
    /// [`select`] for the slices of this subscription.
    pub fn select(
        &self,
        requested: &[SNssai],
        supported: &[SNssai],
        add_subscribed: bool,
    ) -> Selection {
        if !self.has_none {
            return select(requested, &self.slices, supported, add_subscribed);
        }
        let mut out = Selection::default();
        for s in requested.iter().map(normal) {
            if !out.rejected_in_plmn.contains(&s) {
                out.rejected_in_plmn.push(s);
            }
        }
        out
    }

    pub fn from_json(nssai: &serde_json::Value) -> Self {
        let slices = subscribed_from_json(nssai);
        Self {
            has_none: slices.is_empty() && nssai["defaultSingleNssais"].is_array(),
            slices,
            suppress_groups: nssai["suppressNssrgInd"] == true,
        }
    }

    /// Whether `other` says the same, in any order.
    pub(crate) fn is_same_as(&self, other: &Self) -> bool {
        let has_all = |a: &Self, b: &Self| b.slices.iter().all(|s| a.slices.contains(s));
        self.suppress_groups == other.suppress_groups
            && self.has_none == other.has_none
            && has_all(self, other)
            && has_all(other, self)
    }

    /// Whether all of `nssai` can be read: there is a default S-NSSAI, and each one is one. Or
    /// its list is there and empty (#3974).
    pub(crate) fn is_readable(nssai: &serde_json::Value) -> bool {
        let is_empty = |list: &serde_json::Value| list.as_array().is_some_and(Vec::is_empty);
        if is_empty(&nssai["defaultSingleNssais"]) && nssai.get("singleNssais").is_none() {
            return true;
        }
        let all_are_slices = |list: &serde_json::Value| {
            let list = list.as_array().filter(|list| !list.is_empty());
            list.is_some_and(|list| list.iter().all(|s| snssai_from_json(s).is_some()))
        };
        all_are_slices(&nssai["defaultSingleNssais"])
            && nssai.get("singleNssais").is_none_or(all_are_slices)
    }
}

/// The groups that the slices taken so far have in common. TS 23.501 §5.15.12.1: with NSSRG
/// information "the Allowed NSSAI for the UE can only include S-NSSAIs which share a common
/// NSSRG". A slice without a group, next to others that have one, shares none.
struct CommonGroup<'a> {
    subscribed: &'a [Subscribed],
    /// `None`: no slice was taken yet, or the subscription has no groups.
    common: Option<Vec<&'a String>>,
}

impl<'a> CommonGroup<'a> {
    fn of(subscribed: &'a [Subscribed]) -> Self {
        Self {
            subscribed,
            common: None,
        }
    }

    /// Whether `s` has a group in common with the slices taken before. It is then taken too.
    fn take(&mut self, s: &SNssai) -> bool {
        if !has_groups(self.subscribed) {
            return true;
        }
        let groups = groups_of(self.subscribed, s).unwrap_or_default();
        let shared: Vec<&String> = match &self.common {
            None => groups.iter().collect(),
            Some(common) => common
                .iter()
                .copied()
                .filter(|g| groups.contains(g))
                .collect(),
        };
        let fits = !shared.is_empty();
        if fits {
            self.common = Some(shared);
        }
        fits
    }
}

/// Whether the subscription has NSSRG information.
pub(crate) fn has_groups(subscribed: &[Subscribed]) -> bool {
    subscribed.iter().any(|x| !x.groups.is_empty())
}

/// The groups of the subscribed slice `s`.
pub(crate) fn groups_of<'a>(subscribed: &'a [Subscribed], s: &SNssai) -> Option<&'a [String]> {
    let found = subscribed.iter().find(|x| normal(&x.s_nssai) == normal(s));
    found.map(|x| x.groups.as_slice())
}

/// The Subscribed S-NSSAIs of a TS 29.503 `Nssai` (§6.1.6.2.2): the default ones first.
pub fn subscribed_from_json(nssai: &serde_json::Value) -> Vec<Subscribed> {
    let more = nssai["additionalSnssaiData"].as_object();
    let groups = |s: &SNssai| -> Vec<String> {
        let data = more.into_iter().flatten();
        let mut of_s = data.filter(|(key, _)| snssai_from_key(key).as_ref() == Some(s));
        let list = of_s
            .next()
            .and_then(|(_, d)| d["subscribedNsSrgList"].as_array());
        let names = list.into_iter().flatten().filter_map(|g| g.as_str());
        names.map(str::to_string).collect()
    };
    let mut out: Vec<Subscribed> = Vec::new();
    for (member, default) in [("defaultSingleNssais", true), ("singleNssais", false)] {
        for s_nssai in nssai[member].as_array().into_iter().flatten() {
            let Some(s_nssai) = snssai_from_json(s_nssai) else {
                continue;
            };
            if !out.iter().any(|x| x.s_nssai == s_nssai) {
                out.push(Subscribed {
                    groups: groups(&s_nssai),
                    s_nssai,
                    default,
                });
            }
        }
    }
    out
}

/// A TS 29.571 `Snssai`. An SD that is not a hex string makes it no S-NSSAI: without its SD
/// it would be another slice.
pub(crate) fn snssai_from_json(v: &serde_json::Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v.get("sd").filter(|sd| !sd.is_null()) {
        Some(sd) => Some(u32::from_str_radix(sd.as_str()?, 16).ok()?),
        None => None,
    };
    Some(normal(&SNssai { sst, sd }))
}

/// An `Snssai` as the key of a map, `1` or `1-00000A` (TS 29.571 §5.4.4.2).
fn snssai_from_key(key: &str) -> Option<SNssai> {
    let (sst, sd) = nextgcore_sbi::snssai_key::parse(key)?;
    Some(SNssai { sst, sd })
}

/// The same, to be sent.
pub(crate) fn snssai_to_json(s: &SNssai) -> serde_json::Value {
    match normal(s).sd {
        Some(sd) => serde_json::json!({ "sst": s.sst, "sd": format!("{sd:06x}") }),
        None => serde_json::json!({ "sst": s.sst }),
    }
}

/// The outcome of a slice selection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Selection {
    /// The Allowed NSSAI, before network slice admission control.
    pub allowed: Vec<SNssai>,
    /// Requested and not subscribed: rejected for the current PLMN.
    pub rejected_in_plmn: Vec<SNssai>,
    /// Requested and subscribed, and not served here: rejected for the registration area.
    pub rejected_in_area: Vec<SNssai>,
    /// Requested, subscribed and served here, and without a group in common with the ones
    /// allowed before it. It is not a rejected one: the UE can have it without the others. Its
    /// configuration "is not up-to-date" (TS 23.501 §5.15.12.2).
    pub no_common_group: Vec<SNssai>,
    /// The new Configured NSSAI for the UE, when it gets one.
    pub configured: Option<Box<ConfiguredNssai>>,
    /// The home S-NSSAIs of the slices of a UE of another PLMN, as the NSSF says it, or as it
    /// was known before.
    pub mapping: Vec<MappedSlice>,
    /// What else the NSSF said, when it was asked and answered.
    pub information: Option<Box<crate::slice_information::SliceInformation>>,
}

impl Selection {
    /// Allow `slice` whatever the subscription says (TS 23.502 §4.12.2.3, the emergency
    /// S-NSSAI). It is then not a rejected one.
    pub fn allow_for_emergency(&mut self, slice: SNssai) {
        self.rejected_in_plmn
            .retain(|s| normal(s) != normal(&slice));
        self.rejected_in_area
            .retain(|s| normal(s) != normal(&slice));
        self.no_common_group.clear();
        self.allowed.push(slice);
    }
}

/// Select the slices of a registration (TS 23.501 §5.15.5.2.1).
///
/// The Allowed NSSAI is the `requested` S-NSSAIs that are `subscribed` and `supported`. It is
/// the default Subscribed S-NSSAIs that are supported when nothing was requested, or nothing
/// that was requested can be allowed. `add_subscribed` (local policy) adds the other
/// Subscribed S-NSSAIs to it. An empty `supported` is an AMF without slice configuration,
/// which restricts nothing. With no subscribed S-NSSAI at all the supported ones stand for
/// them. The allowed ones have an NSSRG in common when the subscription has such groups
/// (TS 23.501 §5.15.12.1), the ones the UE named first going first.
pub fn select(
    requested: &[SNssai],
    subscribed: &[Subscribed],
    supported: &[SNssai],
    add_subscribed: bool,
) -> Selection {
    let of_the_plmn: Vec<Subscribed>;
    let subscribed = if subscribed.is_empty() {
        of_the_plmn = supported
            .iter()
            .map(|s| Subscribed {
                s_nssai: normal(s),
                default: true,
                groups: Vec::new(),
            })
            .collect();
        &of_the_plmn
    } else {
        subscribed
    };
    let served = |s: &SNssai| supported.is_empty() || holds(supported, s);
    let mut out = Selection::default();
    let mut common = CommonGroup::of(subscribed);
    for s in requested.iter().map(normal) {
        let list = if !subscribed.iter().any(|x| normal(&x.s_nssai) == s) {
            &mut out.rejected_in_plmn
        } else if !served(&s) {
            &mut out.rejected_in_area
        } else if !common.take(&s) {
            &mut out.no_common_group
        } else {
            &mut out.allowed
        };
        if !list.contains(&s) {
            list.push(s);
        }
    }
    let nothing_requested_is_allowed = out.allowed.is_empty();
    for s in subscribed {
        let wanted = add_subscribed || (nothing_requested_is_allowed && s.default);
        let s = normal(&s.s_nssai);
        if wanted && served(&s) && !out.allowed.contains(&s) && common.take(&s) {
            out.allowed.push(s);
        }
    }
    out.allowed.truncate(MAX_ALLOWED);
    out
}

/// What the NSSF answered to a registration's slice selection (TS 29.531 §6.1.6.2.2).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NssfAnswer {
    pub allowed: Vec<SNssai>,
    pub rejected_in_plmn: Vec<SNssai>,
    pub rejected_in_ta: Vec<SNssai>,
    /// The `allowed` ones that have a `mappedHomeSnssai`, with it.
    pub mapped: Vec<ConfiguredSlice>,
    /// `configuredNssai`, for the UE.
    pub configured: Vec<ConfiguredSlice>,
    /// `candidateAmfList`, `targetAmfSet`: the AMFs for the UE.
    pub candidate_amfs: Vec<String>,
    pub target_amf_set: Option<String>,
    /// `nsagInfos`, the slice groups. `None` for an answer that another AMF passed on, whose
    /// message has no place for them.
    pub nsag_infos: Option<Vec<serde_json::Value>>,
    /// `nsiInformationList` of the allowed ones.
    pub instances: Vec<crate::slice_information::SliceInstance>,
}

impl NssfAnswer {
    fn from_json(v: &serde_json::Value) -> Self {
        let list = |member: &str| {
            v[member]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(snssai_from_json)
                .collect()
        };
        // This AMF asks about 3GPP access only.
        let allowed: Vec<&serde_json::Value> = v["allowedNssaiList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|per_access| per_access["allowedSnssaiList"].as_array())
            .flatten()
            .collect();
        Self {
            instances: allowed
                .iter()
                .flat_map(|s| crate::slice_information::SliceInstance::of_allowed(s))
                .collect(),
            allowed: allowed
                .iter()
                .filter_map(|s| snssai_from_json(&s["allowedSnssai"]))
                .collect(),
            mapped: allowed
                .iter()
                .filter_map(|s| {
                    Some(ConfiguredSlice {
                        s_nssai: snssai_from_json(&s["allowedSnssai"])?,
                        home: Some(snssai_from_json(&s["mappedHomeSnssai"])?),
                    })
                })
                .collect(),
            rejected_in_plmn: list("rejectedNssaiInPlmn"),
            rejected_in_ta: list("rejectedNssaiInTa"),
            configured: v["configuredNssai"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| {
                    Some(ConfiguredSlice {
                        s_nssai: snssai_from_json(&c["configuredSnssai"])?,
                        home: snssai_from_json(&c["mappedHomeSnssai"]),
                    })
                })
                .collect(),
            candidate_amfs: v["candidateAmfList"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect(),
            target_amf_set: v["targetAmfSet"].as_str().map(str::to_string),
            nsag_infos: Some(v["nsagInfos"].as_array().cloned().unwrap_or_default()),
        }
    }

    /// Put the slices into a `RegistrationContextContainer` (TS 29.518 §6.1.6.2.42).
    pub(crate) fn add_to_container(&self, container: &mut serde_json::Value) {
        use serde_json::{json, Value};
        let slices = |list: &[SNssai]| -> Vec<Value> { list.iter().map(snssai_to_json).collect() };
        let allowed = self.allowed.iter().map(|s| {
            let mut one = json!({ "allowedSnssai": snssai_to_json(s) });
            let mapped = self.mapped.iter().find(|m| m.s_nssai == *s);
            if let Some(home) = mapped.and_then(|m| m.home.as_ref()) {
                one["mappedHomeSnssai"] = snssai_to_json(home);
            }
            let of_it = self.instances.iter().filter(|i| i.s_nssai == *s);
            let instances: Vec<Value> = of_it.filter_map(|i| i.to_json()).collect();
            if !instances.is_empty() {
                one["nsiInformationList"] = instances.into();
            }
            one
        });
        let allowed: Vec<Value> = allowed.collect();
        if !allowed.is_empty() {
            container["allowedNssai"] =
                json!({ "allowedSnssaiList": allowed, "accessType": "3GPP_ACCESS" });
        }
        let configured = self.configured.iter().map(|c| {
            let mut one = json!({ "configuredSnssai": snssai_to_json(&c.s_nssai) });
            if let Some(home) = &c.home {
                one["mappedHomeSnssai"] = snssai_to_json(home);
            }
            one
        });
        for (name, list) in [
            ("configuredNssai", configured.collect()),
            ("rejectedNssaiInPlmn", slices(&self.rejected_in_plmn)),
            ("rejectedNssaiInTa", slices(&self.rejected_in_ta)),
        ] {
            if !list.is_empty() {
                container[name] = list.into();
            }
        }
    }

    /// The reverse of [`Self::add_to_container`]. `None` without an Allowed NSSAI: the AMF asks
    /// the NSSF itself then.
    pub(crate) fn from_container(container: &serde_json::Value) -> Option<Self> {
        let mut answer = container.clone();
        answer["allowedNssaiList"] = serde_json::json!([container.get("allowedNssai")?]);
        let answer = Self {
            nsag_infos: None,
            ..Self::from_json(&answer)
        };
        Some(answer).filter(|answer| !answer.allowed.is_empty())
    }

    /// The S-NSSAI of the home PLMN that it maps `s` to.
    fn home_of(&self, s: &SNssai) -> Option<&SNssai> {
        let mut all = self.mapped.iter().chain(&self.configured);
        all.find_map(|m| m.home.as_ref().filter(|_| normal(&m.s_nssai) == normal(s)))
    }

    /// The home S-NSSAIs that it names, those of the allowed slices first.
    pub(crate) fn mapping(&self) -> Vec<MappedSlice> {
        let all = self.mapped.iter().chain(&self.configured);
        let mapped = all.filter_map(|m| {
            Some(MappedSlice {
                s_nssai: m.s_nssai.clone(),
                home: m.home.clone()?,
            })
        });
        mapped.collect()
    }

    /// The Configured NSSAI for a UE of another PLMN: what it says, else the slices of
    /// `allowed` with their mapping. The subscription has none of this PLMN. `known` is the
    /// mapping of the slices that the answer has without one.
    pub(crate) fn configured_for_roamer(
        &self,
        allowed: &[SNssai],
        known: &[MappedSlice],
    ) -> Vec<ConfiguredSlice> {
        let of_allowed = allowed.iter().map(|s| ConfiguredSlice {
            s_nssai: s.clone(),
            home: None,
        });
        let mut configured = match self.configured.is_empty() {
            true => of_allowed.collect(),
            false => self.configured.clone(),
        };
        for one in configured.iter_mut().filter(|one| one.home.is_none()) {
            let known = known
                .iter()
                .find(|m| normal(&m.s_nssai) == normal(&one.s_nssai));
            let home = self.home_of(&one.s_nssai);
            one.home = home.or(known.map(|m| &m.home)).cloned();
        }
        configured
    }

    /// What it says about the slices of `ue` beside which are allowed. `None` when it says
    /// nothing of it. When it does not say whether there are slice groups, `ue` keeps its own.
    pub(crate) fn information(
        &self,
        ue: &AmfUe,
        subscription: &Subscription,
    ) -> Option<Box<crate::slice_information::SliceInformation>> {
        let configured: Vec<SNssai> = match self.configured.is_empty() {
            true => subscription
                .slices
                .iter()
                .map(|s| s.s_nssai.clone())
                .collect(),
            false => self.configured.iter().map(|c| c.s_nssai.clone()).collect(),
        };
        use crate::slice_information::SliceInformation;
        let information = match &self.nsag_infos {
            Some(infos) => SliceInformation::of(ue, infos, &configured),
            None if self.instances.is_empty() => return None,
            None => SliceInformation::as_held(ue),
        };
        Some(information.with_instances(&self.instances))
    }

    /// The new Configured NSSAI for `ue`, which had slice groups and has none by `now`: with it
    /// the UE deletes them (TS 24.501 §4.6.2.2 a1) 2)).
    pub(crate) fn without_groups(
        &self,
        ue: &AmfUe,
        subscription: &Subscription,
        now: Option<&crate::slice_information::SliceInformation>,
    ) -> Option<Box<ConfiguredNssai>> {
        use crate::slice_information::{has_groups, knows_groups};
        if !knows_groups(ue) || !has_groups(ue) || now.is_none_or(|now| now.has_groups()) {
            return None;
        }
        let nssrg = ue.gmm_capability.nssrg;
        ConfiguredNssai::for_ue(self.configured.clone(), subscription, nssrg)
            .or_else(|| ConfiguredNssai::of_subscription(subscription, nssrg))
    }
}

/// Apply the NSSF's answer to the selection it was asked for. This AMF stays the serving
/// one, so of the NSSF's Allowed NSSAI it takes what it serves itself. When that is nothing,
/// its own selection stands.
pub fn apply_nssf(mut own: Selection, answer: &NssfAnswer) -> Selection {
    let mut dropped = Vec::new();
    if own.allowed.iter().any(|s| holds(&answer.allowed, s)) {
        own.allowed.retain(|s| {
            let kept = holds(&answer.allowed, s);
            if !kept {
                dropped.push(s.clone());
            }
            kept
        });
    }
    // Only a slice the NSSF names as rejected is told to the UE: one it left out may be a
    // default one the UE did not ask for.
    dropped.retain(|s| holds(&answer.rejected_in_plmn, s) || holds(&answer.rejected_in_ta, s));
    for s in std::mem::take(&mut own.rejected_in_area)
        .into_iter()
        .chain(dropped)
    {
        if holds(&answer.rejected_in_plmn, &s) {
            own.rejected_in_plmn.push(s);
        } else {
            own.rejected_in_area.push(s);
        }
    }
    own
}

/// [`apply_nssf`] for a UE of another PLMN (#4003, TS 23.501 §5.15.5.2.1 (B)). It requests
/// S-NSSAIs of this PLMN, and its subscription has those of its own: `own` has compared them
/// without a mapping, so the NSSF decides which are allowed. Of these it gets the ones that are
/// `supported` here, and whose S-NSSAI of the home PLMN is subscribed where the answer says it.
/// What the answer does not name stays as in `own`, and so does the Allowed NSSAI when none of
/// the answer's can be taken.
///
/// `added` are the ones of `own` that the NSSF was not asked about. They stay, unless the
/// answer is against it.
pub fn apply_nssf_to_roamer(
    own: Selection,
    answer: &NssfAnswer,
    subscription: &Subscription,
    supported: &[SNssai],
    added: &[SNssai],
) -> Selection {
    let is_subscribed = |home: &SNssai| {
        let mut all = subscription.slices.iter();
        all.any(|x| normal(&x.s_nssai) == normal(home))
    };
    let mut allowed: Vec<SNssai> = Vec::new();
    for s in answer.allowed.iter().map(normal) {
        let served = supported.is_empty() || holds(supported, &s);
        if served && answer.home_of(&s).is_none_or(is_subscribed) && !allowed.contains(&s) {
            allowed.push(s);
        }
    }
    if allowed.is_empty() {
        allowed.clone_from(&own.allowed);
    }
    let at_home = |s: &SNssai| answer.home_of(s).map_or_else(|| normal(s), normal);
    let mut common = CommonGroup::of(&subscription.slices);
    for s in &allowed {
        common.take(&at_home(s));
    }
    let configured: Vec<SNssai> = answer
        .configured
        .iter()
        .map(|c| c.s_nssai.clone())
        .collect();
    for s in added {
        let is_of_the_ue = (configured.is_empty() || holds(&configured, s))
            && !holds(&answer.rejected_in_plmn, s)
            && !holds(&answer.rejected_in_ta, s)
            && is_subscribed(&at_home(s));
        if is_of_the_ue && !holds(&allowed, s) && common.take(&at_home(s)) {
            allowed.push(s.clone());
        }
    }
    allowed.truncate(MAX_ALLOWED);
    let mut out = Selection {
        no_common_group: own.no_common_group,
        ..Selection::default()
    };
    out.no_common_group.retain(|s| !holds(&allowed, s));
    // A default one that is not allowed was not requested: only what the NSSF rejects is told.
    let dropped = own.allowed.into_iter().map(|s| (s, None));
    let in_plmn = own.rejected_in_plmn.into_iter().map(|s| (s, Some(true)));
    let in_area = own.rejected_in_area.into_iter().map(|s| (s, Some(false)));
    for (s, own) in dropped.chain(in_plmn).chain(in_area) {
        let is_subscribed = answer.home_of(&s).is_some_and(is_subscribed);
        let of_the_plmn = if holds(&answer.rejected_in_plmn, &s) {
            Some(true)
        } else if holds(&answer.rejected_in_ta, &s) {
            Some(false)
        } else {
            own.map(|of_the_plmn| of_the_plmn && !is_subscribed)
        };
        match of_the_plmn {
            _ if holds(&allowed, &s) => {}
            Some(true) => out.rejected_in_plmn.push(s),
            Some(false) => out.rejected_in_area.push(s),
            None => {}
        }
    }
    out.allowed = allowed;
    out
}

/// Whether `ue` is to get a Configured NSSAI: its subscribed slices changed, or it has none for
/// this PLMN (`defaultConfiguredSnssaiInd` of TS 29.531 Table 6.1.6.2.10-1).
pub(crate) fn needs_configured(ue: &AmfUe) -> bool {
    ue.slicing_subscription_changed || ue.nssai_from_default
}

/// The request target of the Nnssf_NSSelection Get for a registration (TS 29.531
/// §5.2.2.2.2, Table 6.1.3.2.3.1-1).
fn nssf_target(nf_id: &str, ue: &AmfUe, subscription: &Subscription) -> String {
    let (requested, tai) = (&ue.requested_nssai, &ue.nr_tai);
    let requested: Vec<_> = requested
        .iter()
        .take(MAX_ALLOWED)
        .map(snssai_to_json)
        .collect();
    let subscribed: Vec<_> = subscription
        .slices
        .iter()
        .map(|s| {
            let mut one = serde_json::json!({
                "subscribedSnssai": snssai_to_json(&s.s_nssai),
                "defaultIndication": s.default,
            });
            if !s.groups.is_empty() {
                one["subscribedNsSrgList"] = s.groups.clone().into();
            }
            one
        })
        .collect();
    let mut info = serde_json::json!({ "subscribedNssai": subscribed });
    // Table 6.1.6.2.10-1: 1..N of them.
    if !requested.is_empty() {
        info["requestedNssai"] = requested.into();
    }
    if ue.gmm_capability.nssrg {
        info["ueSupNssrgInd"] = true.into();
    } else if subscription.suppress_groups {
        // Table 6.1.6.2.10-1: "may be present and set to true if the ueSupNssrgInd is set to
        // false".
        info["ueSupNssrgInd"] = false.into();
        info["suppressNssrgInd"] = true.into();
    }
    if crate::slice_information::knows_groups(ue) {
        info["nsagSupported"] = true.into();
    }
    // For a UE of another PLMN, as the subscribed ones are of its own (#4011).
    let mapped = crate::slice_mapping::of_requested(ue);
    let mapped = mapped.iter().take(MAX_ALLOWED).map(|m| {
        serde_json::json!({
            "servingSnssai": snssai_to_json(&m.s_nssai),
            "homeSnssai": snssai_to_json(&m.home),
        })
    });
    let mapped: Vec<_> = mapped.collect();
    if !mapped.is_empty() {
        info["mappingOfNssai"] = mapped.into();
    }
    if needs_configured(ue) {
        info["defaultConfiguredSnssaiInd"] = true.into();
    }
    let tai = crate::namf_server::tai_json(tai);
    let encode = |v: &serde_json::Value| {
        nextgcore_sbi::uri_encode::encode_query_value(&v.to_string()).to_string()
    };
    // The PLMN of the SUPI, for a UE of another PLMN than the serving one.
    let home = crate::operator_barring::home_plmn(ue).filter(|home| *home != ue.nr_tai.plmn_id);
    let home = home.map(|home| serde_json::json!({ "mcc": home.mcc(), "mnc": home.mnc() }));
    let home = home.map(|home| format!("&home-plmn-id={}", encode(&home)));
    let home = home.unwrap_or_default();
    format!(
        "/nnssf-nsselection/v2/network-slice-information?nf-type=AMF&nf-id={nf_id}\
         &slice-info-request-for-registration={}&tai={}{home}",
        encode(&info),
        encode(&tai)
    )
}

/// Nnssf_NSSelection_Get for the registration of `ue`, at `nssf`.
pub async fn ask_nssf(
    nssf: &nextgcore_sbi::delegated::Producer,
    nf_id: &str,
    ue: &AmfUe,
    subscription: &Subscription,
) -> SbiResult<NssfAnswer> {
    let client = crate::sbi_path::producer_client(nssf, nextgcore_sbi::types::NfType::Nssf);
    let response = client
        .get(&nssf_target(nf_id, ue, subscription))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("Nnssf_NSSelection failed: {e}")))?;
    if !response.is_success() {
        return Err(crate::sbi_path::peer_status("Nnssf_NSSelection", &response));
    }
    response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .map(|v| NssfAnswer::from_json(&v))
        .ok_or_else(|| SbiError::RequestFailed("Nnssf_NSSelection: no JSON body".to_string()))
}

/// The S-NSSAIs this AMF serves in `plmn`: those configured for it, else for its first PLMN.
pub fn supported_in(ctx: &crate::context::AmfContext, plmn: &PlmnId) -> Vec<SNssai> {
    ctx.plmn_support
        .iter()
        .find(|p| p.plmn_id == *plmn)
        .or_else(|| ctx.plmn_support.first())
        .map(|p| p.s_nssai.clone())
        .unwrap_or_default()
}

/// The S-NSSAI of a new PDU session (TS 24.501 §5.4.5.2.3 and §5.4.5.2.5).
///
/// It is the one the UE named, when that is in the Allowed NSSAI: `None` when it is not, and
/// the message goes to no SMF. For a UE that named none it is a default Subscribed S-NSSAI
/// that is allowed, else the first allowed one.
pub fn session_slice(
    named: Option<&SNssai>,
    allowed: &[SNssai],
    subscribed: &[Subscribed],
) -> Option<SNssai> {
    match named {
        Some(s) => allowed.iter().find(|a| normal(a) == normal(s)).cloned(),
        None => Some(
            subscribed
                .iter()
                .filter(|s| s.default)
                .find_map(|s| allowed.iter().find(|a| normal(a) == normal(&s.s_nssai)))
                .or_else(|| allowed.first())
                .cloned()
                .unwrap_or(SNssai { sst: 1, sd: None }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(sst: u8) -> SNssai {
        SNssai { sst, sd: None }
    }

    fn sd(sst: u8, sd: u32) -> SNssai {
        SNssai { sst, sd: Some(sd) }
    }

    fn subscribed(default: &[SNssai], other: &[SNssai]) -> Vec<Subscribed> {
        let mark = |list: &[SNssai], default| {
            list.iter()
                .map(|s| Subscribed {
                    s_nssai: s.clone(),
                    default,
                    groups: Vec::new(),
                })
                .collect::<Vec<_>>()
        };
        [mark(default, true), mark(other, false)].concat()
    }

    /// #2794: a requested slice that is subscribed and not default is allowed, and only it.
    #[test]
    fn a_requested_non_default_slice_is_allowed() {
        let sub = subscribed(&[s(1)], &[sd(2, 0xA)]);
        let got = select(&[sd(2, 0xA)], &sub, &[s(1), sd(2, 0xA)], false);
        assert_eq!(got.allowed, vec![sd(2, 0xA)]);
        assert!(got.rejected_in_plmn.is_empty() && got.rejected_in_area.is_empty());
    }

    /// #2794: a slice that is not subscribed is rejected; with nothing left of the request
    /// the default ones are allowed.
    #[test]
    fn an_unsubscribed_slice_is_rejected_for_the_plmn() {
        let sub = subscribed(&[s(1)], &[s(2)]);
        let all = [s(1), s(2), s(3)];
        let got = select(&[s(2), s(3)], &sub, &all, false);
        assert_eq!(got.allowed, vec![s(2)]);
        assert_eq!(got.rejected_in_plmn, vec![s(3)]);
        let got = select(&[s(3)], &sub, &all, false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_plmn, vec![s(3)]);
    }

    /// #2794: no request gives the default slices that are served here.
    #[test]
    fn no_request_gives_the_default_slices() {
        let sub = subscribed(&[s(1), s(4)], &[s(2)]);
        let got = select(&[], &sub, &[s(1), s(2)], false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![]);
        // Local policy adds the other subscribed ones.
        assert_eq!(select(&[], &sub, &[], true).allowed, [s(1), s(4), s(2)]);
        // Nothing subscribed: the slices of the PLMN.
        assert_eq!(select(&[], &[], &[s(5)], false).allowed, vec![s(5)]);
        assert!(select(&[], &[], &[], false).allowed.is_empty());
    }

    /// #2794: a slice this AMF does not serve is not allowed.
    #[test]
    fn an_unsupported_slice_is_rejected_for_the_registration_area() {
        let sub = subscribed(&[s(1)], &[s(2)]);
        let got = select(&[s(1), s(2)], &sub, &[s(1)], false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![s(2)]);
        assert!(select(&[], &sub, &[s(3)], false).allowed.is_empty());
    }

    /// #3974: a subscriber with a list of slices that has none gets no slice, and not those of
    /// the PLMN as one without a list does.
    #[test]
    fn a_subscription_with_no_slice_in_its_list_allows_none_3974() {
        let of = |nssai| Subscription::from_json(&nssai);
        let none = of(serde_json::json!({ "defaultSingleNssais": [] }));
        assert!(none.has_none);
        for add_subscribed in [false, true] {
            let got = none.select(&[s(1), s(1)], &[s(1), s(2)], add_subscribed);
            assert!(got.allowed.is_empty() && got.rejected_in_area.is_empty());
            assert_eq!(got.rejected_in_plmn, [s(1)]);
            assert!(none.select(&[], &[s(1)], add_subscribed).allowed.is_empty());
        }
        for list in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] }),
        ] {
            let other = of(list);
            assert!(!other.has_none && !other.is_same_as(&none) && !none.is_same_as(&other));
            assert_eq!(other.select(&[s(1)], &[s(1)], false).allowed, [s(1)]);
        }
    }

    /// The emergency slice is allowed although the subscription refuses it, and is then not
    /// a rejected one too.
    #[test]
    fn the_emergency_slice_is_not_a_rejected_one() {
        let sub = subscribed(&[s(3)], &[s(1)]);
        let mut got = select(&[sd(1, NO_SD), s(3), s(9)], &sub, &[s(2)], false);
        assert_eq!(got.rejected_in_area, vec![s(1), s(3)]);
        got.allow_for_emergency(s(1));
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![s(3)]);
        got.allow_for_emergency(s(9));
        assert!(got.rejected_in_plmn.is_empty());
    }

    /// TS 23.501 §5.15.5.2.2: a session goes on when its slice is requested and allowed.
    #[test]
    fn a_session_ends_with_its_slice() {
        assert!(session_goes_on(&sd(1, NO_SD), &[s(1)], &[s(1), s(2)]));
        assert!(!session_goes_on(&s(2), &[s(1)], &[s(1), s(2)]));
        assert!(!session_goes_on(&s(1), &[s(1)], &[s(2)]));
        assert!(!session_goes_on(&sd(1, 7), &[s(1)], &[s(1)]));
    }

    #[test]
    fn the_order_and_an_absent_sd_do_not_make_other_slices() {
        assert!(same_slices(&[s(1), sd(2, NO_SD)], &[s(2), s(1), s(1)]));
        assert!(!same_slices(&[s(1)], &[s(1), s(2)]));
        assert!(!same_slices(&[s(1), s(2)], &[s(1)]));
        assert!(!same_slices(&[sd(1, 7)], &[s(1)]));
    }

    /// #2794, TS 24.501 §9.11.3.37 NOTE 2.
    #[test]
    fn nine_slices_give_eight() {
        let nine: Vec<_> = (1..=9).map(s).collect();
        let got = select(&[], &subscribed(&nine, &[]), &nine, false);
        assert_eq!(got.allowed, nine[..8]);
    }

    /// TS 23.003 §28.4.2: SD FFFFFF is no SD.
    #[test]
    fn an_sd_of_all_ones_is_no_sd() {
        let sub = subscribed(&[s(1)], &[]);
        assert_eq!(
            select(&[sd(1, NO_SD)], &sub, &[sd(1, NO_SD)], false).allowed,
            vec![s(1)]
        );
        let none = 0xFF;
        for (value, wanted) in [
            (&[1][..], Some((s(1), None))),
            (&[1, none, none, none], Some((s(1), None))),
            (&[1, 0, 0, 5], Some((sd(1, 5), None))),
            // #4011: with the S-NSSAI of the home PLMN.
            (&[1, 7], Some((s(1), Some(s(7))))),
            (&[1, 0, 0, 5, 7], Some((sd(1, 5), Some(s(7))))),
            (
                &[1, 0, 0, 5, 7, 1, 2, 3],
                Some((sd(1, 5), Some(sd(7, 0x010203)))),
            ),
            (
                &[1, none, none, none, 7, 0, 0, 9],
                Some((s(1), Some(sd(7, 9)))),
            ),
            (
                &[1, 0, 0, 5, 7, none, none, none],
                Some((sd(1, 5), Some(s(7)))),
            ),
            (&[], None),
            (&[1, 0, 0], None),
            (&[1, 0, 0, 5, 7, 1], None),
            (&[1, 0, 0, 5, 7, 1, 2], None),
            (&[1, 0, 0, 5, 7, 1, 2, 3, 4], None),
        ] {
            assert_eq!(parse_snssai_value(value), wanted, "{value:?}");
        }
    }

    /// #2794: both subscribed lists are read, and the default mark is kept.
    #[test]
    fn both_subscribed_lists_are_read() {
        let got = subscribed_from_json(&serde_json::json!({
            "defaultSingleNssais": [{ "sst": 1 }],
            "singleNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }, { "sst": 3, "sd": "x" }],
        }));
        assert_eq!(got, subscribed(&[s(1)], &[sd(2, 0xA)]));
    }

    /// #2793: the slice the UE named, or a refusal; without one the default.
    #[test]
    fn the_slice_of_a_session() {
        let sub = subscribed(&[s(2)], &[s(1), s(3)]);
        let allowed = [s(1), s(2)];
        assert_eq!(session_slice(Some(&s(1)), &allowed, &sub), Some(s(1)));
        assert_eq!(session_slice(Some(&s(3)), &allowed, &sub), None);
        assert_eq!(session_slice(None, &allowed, &sub), Some(s(2)));
        assert_eq!(session_slice(None, &[s(1)], &sub), Some(s(1)));
    }

    /// #2815: the NSSF's rejection for the PLMN is taken over, and a slice it allows that is
    /// not served here stays rejected for the registration area.
    #[test]
    fn the_nssf_answer_is_applied() {
        let own = Selection {
            allowed: vec![s(1), s(4)],
            rejected_in_plmn: vec![],
            rejected_in_area: vec![s(2), s(3)],
            ..Selection::default()
        };
        let answer = NssfAnswer::from_json(&serde_json::json!({
            "allowedNssaiList": [{
                "allowedSnssaiList": [
                    { "allowedSnssai": { "sst": 1 } },
                    { "allowedSnssai": { "sst": 3 } },
                ],
                "accessType": "3GPP_ACCESS",
            }],
            "rejectedNssaiInPlmn": [{ "sst": 2 }],
            "rejectedNssaiInTa": [{ "sst": 4 }],
        }));
        let got = apply_nssf(own.clone(), &answer);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_plmn, vec![s(2)]);
        assert_eq!(got.rejected_in_area, vec![s(3), s(4)]);
        // An answer that allows nothing served here changes nothing.
        assert_eq!(apply_nssf(own.clone(), &NssfAnswer::default()), own);
    }

    /// #4003: of a roamer the NSSF's answer decides, with its mapping. `own` is what the
    /// comparison without it gives for a subscription of SST 1 (default) and 2 at home.
    #[test]
    fn the_nssf_decides_for_a_roamer_4003() {
        let subscription = Subscription {
            slices: subscribed(&[s(1)], &[s(2)]),
            ..Subscription::default()
        };
        let supported = [s(1), s(5), s(6), s(7)];
        let allowed = |list: &[(u8, Option<u8>)]| {
            let list = list.iter().map(|(sst, home)| {
                let mut one = serde_json::json!({ "allowedSnssai": { "sst": sst } });
                if let Some(home) = home {
                    one["mappedHomeSnssai"] = serde_json::json!({ "sst": home });
                }
                one
            });
            let list: Vec<_> = list.collect();
            serde_json::json!({ "allowedNssaiList":
                [{ "allowedSnssaiList": list, "accessType": "3GPP_ACCESS" }] })
        };
        let with = |list: &[(u8, Option<u8>)], member: &str, value| {
            let mut answer = allowed(list);
            answer[member] = value;
            answer
        };
        let sst = |sst: u8| serde_json::json!([{ "sst": sst }]);
        let all = |list: &[u8]| -> Vec<SNssai> { list.iter().map(|sst| s(*sst)).collect() };
        let (five, both) = ([(5, Some(1))], [(5, Some(1)), (6, Some(2))]);
        let six = serde_json::json!([{ "configuredSnssai": { "sst": 6 },
            "mappedHomeSnssai": { "sst": 2 } }]);
        let cases: [(&[u8], _, [&[u8]; 3]); 10] = [
            (&[5, 6], allowed(&both), [&[5, 6], &[], &[]]),
            // One is not allowed: as the NSSF says, else by its mapping, else as before.
            (
                &[5, 6],
                with(&five, "rejectedNssaiInPlmn", sst(6)),
                [&[5], &[6], &[]],
            ),
            (
                &[5, 6],
                with(&five, "rejectedNssaiInTa", sst(6)),
                [&[5], &[], &[6]],
            ),
            (
                &[5, 6],
                with(&five, "configuredNssai", six),
                [&[5], &[], &[6]],
            ),
            (&[5, 6], allowed(&five), [&[5], &[6], &[]]),
            // The mapping can be left out, and a wrong one is not taken: then the default one
            // stands.
            (&[5], allowed(&[(5, None)]), [&[5], &[], &[]]),
            (&[5], allowed(&[(5, Some(3))]), [&[1], &[5], &[]]),
            // Not served here.
            (&[5], allowed(&[(8, Some(1))]), [&[1], &[5], &[]]),
            // Nothing requested, and an answer without a slice.
            (
                &[],
                allowed(&[(7, Some(1)), (7, Some(1))]),
                [&[7], &[], &[]],
            ),
            (&[5], serde_json::json!({}), [&[1], &[5], &[]]),
        ];
        for (requested, answer, wanted) in cases {
            let own = subscription.select(&all(requested), &supported, false);
            assert_eq!(own.allowed, [s(1)]);
            let got = NssfAnswer::from_json(&answer);
            let got = apply_nssf_to_roamer(own, &got, &subscription, &supported, &[]);
            let got = [got.allowed, got.rejected_in_plmn, got.rejected_in_area];
            assert_eq!(got, wanted.map(all), "{requested:?} {answer}");
        }
        // `amf.allow_all_subscribed_nssai`: the NSSF was not asked about SST 2 by its name.
        let two = serde_json::json!([{ "configuredSnssai": { "sst": 2 } }]);
        let other = serde_json::json!([{ "configuredSnssai": { "sst": 2 },
            "mappedHomeSnssai": { "sst": 3 } }]);
        let one = [(1, None)];
        for (answer, wanted) in [
            (allowed(&one), &[1, 2][..]),
            (with(&one, "configuredNssai", two), &[1, 2]),
            // It is another slice here, or not of this UE.
            (with(&one, "configuredNssai", other), &[1]),
            (
                with(
                    &one,
                    "configuredNssai",
                    serde_json::json!([{ "configuredSnssai": { "sst": 1 } }]),
                ),
                &[1],
            ),
            (with(&one, "rejectedNssaiInPlmn", sst(2)), &[1]),
            (with(&one, "rejectedNssaiInTa", sst(2)), &[1]),
        ] {
            let own = subscription.select(&[s(1)], &[], true);
            assert_eq!(own.allowed, [s(1), s(2)]);
            let got = NssfAnswer::from_json(&answer);
            let got = apply_nssf_to_roamer(own, &got, &subscription, &[], &[s(2)]);
            assert_eq!(got.allowed, all(wanted), "{answer}");
        }
        // Without a group in common it is not added.
        let grouped = Subscription {
            slices: in_groups(&[(1, &["a"], true), (2, &["b"], false)]),
            ..Subscription::default()
        };
        let got = NssfAnswer::from_json(&allowed(&one));
        let got = apply_nssf_to_roamer(Selection::default(), &got, &grouped, &[], &[s(2)]);
        assert_eq!(got.allowed, [s(1)]);

        // Another AMF gets the mapping too.
        let mut container = serde_json::json!({});
        let answer = NssfAnswer::from_json(&allowed(&both));
        answer.add_to_container(&mut container);
        let got = NssfAnswer::from_container(&container).expect("the slices");
        assert_eq!(got.mapped, answer.mapped);
        assert_eq!(got.home_of(&s(6)), Some(&s(2)));
    }

    /// #3619, TS 29.518 §6.1.6.2.42: the instances go to another AMF with the slices. Without
    /// them the message says nothing of them. Neither says whether there are slice groups, so
    /// the UE keeps its own.
    #[test]
    fn the_slice_instances_are_passed_on() {
        let nsi = serde_json::json!([{ "nrfId": "http://192.0.2.1", "nsiId": "a" }]);
        let answer = |nsi: Option<&serde_json::Value>| {
            let mut one = serde_json::json!({ "allowedSnssai": { "sst": 1 } });
            if let Some(nsi) = nsi {
                one["nsiInformationList"] = nsi.clone();
            }
            NssfAnswer::from_json(&serde_json::json!({ "allowedNssaiList": [{
                "allowedSnssaiList": [one, { "allowedSnssai": { "sst": 2 } }],
                "accessType": "3GPP_ACCESS",
            }]}))
        };
        let mut ue = AmfUe::default();
        ue.gmm_capability.nsag = true;
        let groups = serde_json::json!({ "nsagIds": [7], "snssaiList": [{ "sst": 1 }] });
        ue.slice_information = Some(crate::slice_information::SliceInformation::of(
            &ue,
            &[groups],
            &[s(1)],
        ));
        for nsi in [Some(&nsi), None] {
            let mut container = serde_json::json!({});
            answer(nsi).add_to_container(&mut container);
            let list = &container["allowedNssai"]["allowedSnssaiList"];
            assert_eq!(list[0].get("nsiInformationList"), nsi);
            assert_eq!(list[1].get("nsiInformationList"), None);
            let got = NssfAnswer::from_container(&container).expect("the slices");
            assert_eq!(got.instances, answer(nsi).instances);
            assert_eq!(got.instances.len(), usize::from(nsi.is_some()));
            let information = got.information(&ue, &Subscription::default());
            let wanted = nsi.map(|_| {
                crate::slice_information::SliceInformation::as_held(&ue)
                    .with_instances(&got.instances)
            });
            assert_eq!(information, wanted);
            assert!(information.is_none_or(|i| i.has_groups()));
        }
    }

    /// `list` of `(sst, groups, default)`.
    fn in_groups(list: &[(u8, &[&str], bool)]) -> Vec<Subscribed> {
        list.iter()
            .map(|(sst, groups, default)| Subscribed {
                s_nssai: s(*sst),
                default: *default,
                groups: groups.iter().map(|g| g.to_string()).collect(),
            })
            .collect()
    }

    /// #3285, TS 23.501 §5.15.12.1: the allowed slices share a group, the ones the UE named
    /// first going first. One that does not fit is no rejected one.
    #[test]
    fn the_allowed_slices_share_a_group() {
        let sub = in_groups(&[
            (1, &["1"], true),
            (2, &["1", "2"], false),
            (3, &["2"], false),
            (4, &[], false),
        ]);
        for (requested, allowed, left) in [
            (&[1, 2, 3][..], &[1, 2][..], &[3][..]),
            (&[3, 2, 1], &[3, 2], &[1]),
            (&[2, 1, 2], &[2, 1], &[]),
            // 2 shares a group with 1 and one with 3, and those two share none.
            (&[2, 3, 1], &[2, 3], &[1]),
            // A slice without a group shares none, and the default one is allowed instead.
            (&[4], &[1], &[4]),
            (&[], &[1], &[]),
        ] {
            let list = |of: &[u8]| of.iter().copied().map(s).collect::<Vec<_>>();
            let got = select(&list(requested), &sub, &[], false);
            assert_eq!(got.allowed, list(allowed), "requested {requested:?}");
            assert_eq!(got.no_common_group, list(left), "requested {requested:?}");
            assert!(got.rejected_in_plmn.is_empty() && got.rejected_in_area.is_empty());
        }
        // One that is not served here takes no part in it.
        let got = select(&[s(3), s(1)], &sub, &[s(1), s(2)], false);
        assert_eq!((got.allowed, got.no_common_group), (vec![s(1)], vec![]));
        // Local policy adds what fits.
        assert_eq!(select(&[], &sub, &[], true).allowed, [s(1), s(2)]);
    }

    /// The groups of a slice are found by its key, and only strings are groups.
    #[test]
    fn the_groups_of_a_subscription_are_read() {
        let got = Subscription::from_json(&serde_json::json!({
            "defaultSingleNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }],
            "singleNssais": [{ "sst": 3 }, { "sst": 4 }],
            "additionalSnssaiData": {
                "1": { "subscribedNsSrgList": ["1", 2, "x"] },
                "2-00000a": { "subscribedNsSrgList": ["5"] },
                "3-00000a": { "subscribedNsSrgList": ["6"] },
                "4": { "subscribedNsSrgList": "7" },
                "nothing": { "subscribedNsSrgList": ["8"] },
            },
            "suppressNssrgInd": true,
        }));
        let groups: Vec<_> = got.slices.iter().map(|x| x.groups.join(" ")).collect();
        assert_eq!(groups, ["1 x", "5", "", ""]);
        assert!(got.suppress_groups);
        let none = Subscription::from_json(&serde_json::Value::Null);
        assert_eq!(none, Subscription::default());
    }
}
