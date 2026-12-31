//! #4020: a PDU session of a roamer counts for the S-NSSAI of the serving PLMN and for the mapped
//! one of the home PLMN (TS 23.502 §4.2.11.5.1), for the home PLMNs of `smf.nsac_home_plmns`.
//!
//! The setting is needed, as a create of the AMF has no home PLMN, and a SUPI does not say how
//! long its MNC is.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::context::PolicyBinding;
use crate::home_slice::HomeSlice;
use crate::policy::NsacAdmission;

type Plmn = (String, String);

/// One of `smf.nsac_home_plmns[]`.
#[derive(Debug, Deserialize)]
pub struct PlmnYaml {
    mcc: serde_yaml::Value,
    mnc: serde_yaml::Value,
}

/// The PLMNs of the setting.
pub fn parse(setting: Vec<PlmnYaml>) -> Result<Vec<Plmn>, String> {
    use nextgcore_core::plmn::{config_digits, PlmnPart};
    let one = |(at, plmn): (usize, &PlmnYaml)| {
        let field = |name: &str| format!("smf.nsac_home_plmns[{at}].{name}");
        let mcc = config_digits(&field("mcc"), PlmnPart::Mcc, &plmn.mcc)?;
        let mnc = config_digits(&field("mnc"), PlmnPart::Mnc, &plmn.mnc)?;
        Ok((mcc, mnc))
    };
    setting.iter().enumerate().map(one).collect()
}

/// The S-NSSAI of the home PLMN that a session is counted for too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeCount {
    pub slice: HomeSlice,
    pub plmn: Plmn,
    pub serving: Plmn,
    /// The session is not counted for the S-NSSAI of the serving PLMN.
    #[serde(default)]
    pub alone: bool,
}

fn plmn_id((mcc, mnc): &Plmn) -> Value {
    json!({ "mcc": mcc, "mnc": mnc })
}

impl HomeCount {
    /// The one for a session of `supi`, whose S-NSSAI in the home PLMN is `slice`. `None` when
    /// the setting does not have the home PLMN.
    pub fn of(supi: &str, slice: Option<&HomeSlice>, serving: Option<&Plmn>) -> Option<Self> {
        let (slice, serving) = (slice?, serving?);
        let imsi = supi.strip_prefix("imsi-")?;
        let ctx = crate::context::smf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let is_home = |(mcc, mnc): &&Plmn| {
            let rest = imsi.strip_prefix(mcc.as_str());
            rest.is_some_and(|rest| rest.starts_with(mnc.as_str()))
        };
        let homes = ctx.nsac_home_plmns.iter().filter(is_home);
        // 310-26 and 310-260 are two networks: the longer one is what the operator means.
        let plmn = homes.max_by_key(|(_, mnc)| mnc.len())?;
        (plmn != serving).then(|| Self {
            slice: slice.clone(),
            plmn: plmn.clone(),
            serving: serving.clone(),
            alone: false,
        })
    }

    fn alone(&self) -> Self {
        Self {
            alone: true,
            ..self.clone()
        }
    }

    /// The operations for the S-NSSAIs that are counted, from the `own` one for that of the
    /// serving PLMN (TS 29.536 Table 6.1.6.2.5-1).
    pub fn operations(&self, mut own: Value) -> Vec<Value> {
        own["plmnId"] = plmn_id(&self.serving);
        own["nsacMode"] = "VPLMN_ADMISSION".into();
        let mut home = own.clone();
        home["snssai"] = self.slice.to_json();
        home["plmnId"] = plmn_id(&self.plmn);
        home["servingPlmnId"] = plmn_id(&self.serving);
        match self.alone {
            true => vec![home],
            false => vec![own, home],
        }
    }

    /// Which of `failures`, a list of `AcuFailureItem`, are for the S-NSSAI of the home PLMN.
    ///
    /// The `plmnId` says it, and without one the value of the S-NSSAI. When the two S-NSSAIs
    /// have the same value, an item without a `plmnId` is for the one of the serving PLMN, and
    /// a second one is for that of the home PLMN: nsacfd names no PLMN for its own slices.
    fn are_of(&self, failures: &[Value], own: (u8, Option<&str>)) -> Vec<bool> {
        let of: Vec<_> = failures.iter().map(|f| self.is_of(f, own)).collect();
        let mut has_own = of.contains(&Some(false));
        of.into_iter()
            .map(|of| of.unwrap_or_else(|| std::mem::replace(&mut has_own, true)))
            .collect()
    }

    /// The same for one of them, `None` when it does not say it.
    fn is_of(&self, failed: &Value, own: (u8, Option<&str>)) -> Option<bool> {
        if failed["plmnId"].is_object() {
            return Some(failed["plmnId"] == plmn_id(&self.plmn));
        }
        let failed = &failed["snssai"];
        let failed = (failed["sst"].as_u64(), lower(failed["sd"].as_str()));
        let is = |(sst, sd): (u8, Option<&str>)| failed == (Some(sst.into()), lower(sd));
        let is_home = is(self.slice.slice());
        (!is_home || !is(own)).then_some(is_home)
    }
}

fn lower(sd: Option<&str>) -> Option<String> {
    sd.map(str::to_ascii_lowercase)
}

/// What a 200 of the NSACF says of a session, by the `failures` of its SUPI.
pub fn verdict(
    failures: &Value,
    own: (u8, Option<&str>),
    home: Option<&HomeCount>,
) -> NsacAdmission {
    let (Some(home), Some(failures)) = (home, failures.as_array()) else {
        return match failures.is_null() {
            true => NsacAdmission::Admitted,
            false => NsacAdmission::Rejected,
        };
    };
    let of = home.are_of(failures, own);
    // The NSACF has no maximum for it: the session is not limited by the home PLMN.
    let is_limited = std::iter::zip(&of, failures)
        .any(|(is_home, failed)| *is_home && failed["reason"] != "SLICE_NOT_FOUND");
    match (of.contains(&false), of.contains(&true)) {
        (false, false) => NsacAdmission::Admitted,
        (true, true) => NsacAdmission::Rejected,
        (true, false) => NsacAdmission::PartlyRejected {
            counted: Some(home.alone()),
        },
        (false, true) if is_limited => NsacAdmission::PartlyRejected { counted: None },
        (false, true) => NsacAdmission::NotLimitedAtHome,
    }
}

/// What a session is counted under at the NSACF, with its SUPI and PSI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    pub sst: u8,
    pub sd: Option<String>,
    pub home: Option<HomeCount>,
}

impl Counted {
    pub fn of(binding: &PolicyBinding) -> Self {
        Self {
            sst: binding.sst,
            sd: binding.sd.clone(),
            home: binding.nsac_home.clone(),
        }
    }

    fn own(&self) -> Option<(u8, Option<String>)> {
        let alone = self.home.as_ref().is_some_and(|home| home.alone);
        (!alone).then(|| (self.sst, lower(self.sd.as_deref())))
    }

    /// Two S-NSSAIs of the serving PLMN can be one of the home PLMN.
    fn at_home(&self) -> Option<(&Plmn, u8, Option<String>)> {
        let home = self.home.as_ref()?;
        Some((&home.plmn, home.slice.sst, lower(home.slice.sd.as_deref())))
    }

    /// Whether the counts of the one are those of the other.
    pub fn is_same(&self, other: &Self) -> bool {
        self.own() == other.own() && self.at_home() == other.at_home()
    }

    /// Whether giving back the one takes a count of the other.
    pub fn shares_with(&self, other: &Self) -> bool {
        let own = self.own().is_some() && self.own() == other.own();
        own || (self.home.is_some() && self.at_home() == other.at_home())
    }

    /// What can be given back while the session with `live` is there.
    pub fn without(mut self, live: &Self) -> Option<Self> {
        let own = self.own().filter(|own| Some(own) != live.own().as_ref());
        if self.at_home() == live.at_home() {
            self.home = None;
        }
        match (own, &self.home) {
            (Some(_), _) => Some(self),
            (None, Some(home)) => {
                self.home = Some(home.alone());
                Some(self)
            }
            (None, None) => None,
        }
    }
}
