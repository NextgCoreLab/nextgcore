//! `nssf.nssai_mapping[]`: which S-NSSAI of a home PLMN an S-NSSAI of this PLMN stands for (TS
//! 23.501 §5.15.4.1 and §5.15.6).

use std::sync::Mutex;

use crate::context::{PlmnId, SNssai};

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The home PLMN of the UEs that it is for. `None`: of any.
    pub home_plmn: Option<PlmnId>,
    pub serving: SNssai,
    pub home: SNssai,
}

/// Set at the start, before the first request.
static TABLE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

pub fn set(entries: Vec<Entry>) {
    for (i, e) in entries.iter().enumerate() {
        let same = |x: &Entry| x.serving == e.serving && x.home_plmn == e.home_plmn;
        if entries[..i].iter().any(same) {
            log::warn!(
                "nssf.nssai_mapping[{i}] is not used: an entry before it is for the same S-NSSAI"
            );
        }
    }
    *TABLE.lock().unwrap_or_else(|e| e.into_inner()) = entries;
}

/// The `(serving, home)` pairs for a UE of `home_plmn`: those of its PLMN, then those of any.
/// Only the latter when its PLMN is not known.
fn pairs_for(home_plmn: Option<&PlmnId>) -> Vec<(SNssai, SNssai)> {
    let table = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let own = table
        .iter()
        .filter(|e| e.home_plmn.is_some() && e.home_plmn.as_ref() == home_plmn);
    own.chain(table.iter().filter(|e| e.home_plmn.is_none()))
        .map(|e| (e.serving.clone(), e.home.clone()))
        .collect()
}

/// The mapping for a UE: the one of the operator goes before what the request says.
#[derive(Debug, Clone, Default)]
pub struct SliceMapping {
    configured: Vec<(SNssai, SNssai)>,
    requested: Vec<(SNssai, SNssai)>,
}

fn home_in<'a>(pairs: &'a [(SNssai, SNssai)], serving: &SNssai) -> Option<&'a SNssai> {
    pairs.iter().find(|(s, _)| s == serving).map(|(_, h)| h)
}

impl SliceMapping {
    /// For a UE of `home_plmn`.
    pub fn configured_for(home_plmn: Option<&PlmnId>) -> Self {
        Self {
            configured: pairs_for(home_plmn),
            requested: Vec::new(),
        }
    }

    /// The same, completed by the `mappingOfNssai` of the request.
    pub fn completed_by(mut self, requested: &[(SNssai, SNssai)]) -> Self {
        self.requested = requested.to_vec();
        self
    }

    /// What the operator says that `serving` stands for.
    pub fn configured_home_of(&self, serving: &SNssai) -> Option<&SNssai> {
        home_in(&self.configured, serving)
    }

    pub fn home_of(&self, serving: &SNssai) -> Option<&SNssai> {
        self.configured_home_of(serving)
            .or_else(|| home_in(&self.requested, serving))
    }

    /// The S-NSSAIs of this PLMN that stand for `home`.
    pub fn serving_of(&self, home: &SNssai) -> Vec<SNssai> {
        for pairs in [&self.configured, &self.requested] {
            let mut found: Vec<SNssai> = Vec::new();
            for (serving, _) in pairs.iter().filter(|(_, h)| h == home) {
                if self.home_of(serving) == Some(home) && !found.contains(serving) {
                    found.push(serving.clone());
                }
            }
            if !found.is_empty() {
                return found;
            }
        }
        Vec::new()
    }

    /// [`Self::serving_of`]. A slice that no mapping names has the same S-NSSAI in both PLMNs,
    /// unless that one stands for another slice here.
    pub fn serving_or_same(&self, home: &SNssai) -> Vec<SNssai> {
        let found = self.serving_of(home);
        let is_named = self.configured.iter().any(|(_, h)| h == home);
        if found.is_empty() && !is_named && self.home_of(home).is_none() {
            return vec![home.clone()];
        }
        found
    }
}
