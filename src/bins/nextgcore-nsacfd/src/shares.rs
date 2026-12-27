//! The shares of the limit of a slice in the hierarchical architecture (#3008, TS 23.501
//! §5.15.11.1.2, TS 23.502 §4.2.11.2a and §4.2.11.4a).
//!
//! The primary NSACF of an S-NSSAI has the limit of the network. A distributed one starts with
//! nothing and gets a share when it needs one. The primary keeps a ledger of the shares: with
//! its own UEs and sessions they are never more than the limit.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::context::{update_eac, EacTransition, NsacfContext, SNssai, SliceQuota};
use crate::moved::AtPrimary;

/// The most that is given at once. A slice without a limit has room for more than some
/// receivers can read as a number.
const MAX_STEP: u64 = i32::MAX as u64;

/// What an NSACF is for an S-NSSAI (TS 29.536 §4.1A).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Role {
    /// It has a limit of its own, and asks nobody.
    #[default]
    Independent,
    /// Its limit is a share, from the primary NSACF.
    Distributed,
    /// It has the limit of the network, and counts UEs and sessions of its own too.
    Primary,
}

impl Role {
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Independent, Self::Distributed, Self::Primary]
            .into_iter()
            .find(|role| role.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Independent => "independent",
            Self::Distributed => "distributed",
            Self::Primary => "primary",
        }
    }
}

/// What is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Counted {
    Ues,
    PduSessions,
}

/// The shares given, by the NF instance ID of the distributed NSACF and its S-NSSAI. It can
/// have several under one S-NSSAI of the primary that has no SD.
type Ledger = BTreeMap<(String, String), Entry>;

#[derive(Debug, Clone, Copy)]
struct Entry {
    share: u64,
    /// The last answer with this share, see [`Shares::answers`].
    answer: u64,
}

/// The role of a [`SliceQuota`], and what a primary NSACF gave of it.
#[derive(Debug, Clone, Default)]
pub struct Shares {
    role: Role,
    /// The configuration has the slice. Without it, the role and the ledger of the state file are
    /// only kept: what was given stays given.
    configured: bool,
    /// How much the primary gives at once; without it a tenth of the limit.
    step: Option<u64>,
    /// How many UEs the primary keeps for its own entries; without it a tenth of the limit.
    reserved: Option<u64>,
    /// Of a distributed one.
    pub at_primary: AtPrimary,
    /// Of a distributed one: how often the primary replaced its limits since the start.
    replaced: u64,
    /// Of a primary one: how many shares it answered since the start.
    answers: u64,
    ues: Ledger,
    pdu_sessions: Ledger,
}

impl Shares {
    /// The role that is in force.
    pub fn role(&self) -> Role {
        match self.configured {
            true => self.role,
            false => Role::Independent,
        }
    }

    fn ledger(&self, counted: Counted) -> &Ledger {
        match counted {
            Counted::Ues => &self.ues,
            Counted::PduSessions => &self.pdu_sessions,
        }
    }

    fn ledger_mut(&mut self, counted: Counted) -> &mut Ledger {
        match counted {
            Counted::Ues => &mut self.ues,
            Counted::PduSessions => &mut self.pdu_sessions,
        }
    }

    /// Write what the answer to an asker says into the ledger.
    fn answer(&mut self, counted: Counted, asker: (String, String), share: u64) {
        self.answers += 1;
        let answer = self.answers;
        let entry = Entry { share, answer };
        self.ledger_mut(counted).insert(asker, entry);
    }

    fn given(&self, counted: Counted) -> u64 {
        let shares = self.ledger(counted).values();
        shares.fold(0, |sum, entry| sum.saturating_add(entry.share))
    }

    /// The members of the state file. None for an independent NSACF.
    pub fn save(&self, quota: &mut Value) {
        if self.role == Role::Independent {
            return;
        }
        let list = |ledger: &Ledger| -> Value {
            let share =
                |((nf, slice), entry): (&(String, String), &Entry)| json!([nf, slice, entry.share]);
            ledger.iter().map(share).collect()
        };
        quota["role"] = json!(self.role.name());
        self.at_primary.save(quota);
        quota["givenUes"] = list(&self.ues);
        quota["givenPduSessions"] = list(&self.pdu_sessions);
    }

    pub fn load(quota: &Value) -> Self {
        let ledger = |member: &str| -> Ledger {
            let share = |entry: &Value| {
                let text = |at: usize| entry.get(at)?.as_str().map(String::from);
                let share = entry.get(2)?.as_u64()?;
                Some(((text(0)?, text(1)?), Entry { share, answer: 0 }))
            };
            let entries = quota.get(member).and_then(Value::as_array);
            entries.into_iter().flatten().filter_map(share).collect()
        };
        let role = quota.get("role").and_then(Value::as_str);
        Self {
            role: role.and_then(Role::parse).unwrap_or_default(),
            configured: false,
            step: None,
            reserved: None,
            at_primary: AtPrimary::load(quota),
            replaced: 0,
            answers: 0,
            ues: ledger("givenUes"),
            pdu_sessions: ledger("givenPduSessions"),
        }
    }
}

impl SliceQuota {
    fn limit(&self, counted: Counted) -> u64 {
        match counted {
            Counted::Ues => self.max_ues,
            Counted::PduSessions => self.max_pdu_sessions,
        }
    }

    /// How many UEs or sessions this NSACF may have itself: its limit without what it gave.
    pub fn own_limit(&self, counted: Counted) -> u64 {
        self.limit(counted)
            .saturating_sub(self.shares.given(counted))
    }

    fn count(&self, counted: Counted) -> u64 {
        match counted {
            Counted::Ues => self.current_ues(),
            Counted::PduSessions => self.current_pdu_sessions(),
        }
    }

    /// What a primary NSACF does not give: its own entries, or more.
    ///
    /// "The Primary NSACF always reserves part of the global maximum number for its own use"
    /// (TS 23.502 §4.2.11.2a NOTE 2): for UEs that move. Its own entries are in that part.
    fn kept(&self, counted: Counted) -> u64 {
        let reserved = match counted {
            Counted::Ues => self.shares.reserved.unwrap_or(self.max_ues / 10),
            Counted::PduSessions => 0,
        };
        self.count(counted).max(reserved)
    }

    /// How much a primary NSACF gives at once.
    fn step(&self, counted: Counted) -> u64 {
        let tenth = self.limit(counted).div_ceil(10);
        self.shares.step.unwrap_or(tenth).clamp(1, MAX_STEP)
    }

    /// The new share of `asker`, or `None` when there is no more for it.
    ///
    /// `held` is the limit that the asker has now, if it says so. When the ledger has more, the
    /// asker lost its state, or an answer did not reach it: it gets that share again.
    fn give(
        &mut self,
        counted: Counted,
        asker: (String, String),
        held: Option<u64>,
    ) -> Option<u64> {
        let room = self.own_limit(counted).saturating_sub(self.kept(counted));
        let entry = self.shares.ledger(counted).get(&asker);
        let share = entry.map_or(0, |entry| entry.share);
        let held = held.unwrap_or(share);
        if held < share {
            self.shares.answer(counted, asker, share);
            return Some(share);
        }
        let wanted = held.saturating_add(self.step(counted));
        let new = wanted.min(share.saturating_add(room));
        if new > share {
            self.shares.answer(counted, asker, new);
        }
        (new > held).then_some(new)
    }
}

/// The limit of a distributed NSACF when it asks for more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub limit: u64,
    replaced: u64,
}

/// An entry of the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The NF instance ID.
    pub nf: String,
    /// The S-NSSAI as that NSACF has it.
    pub s_nssai: SNssai,
    pub share: u64,
    answer: u64,
}

/// What a primary NSACF answers.
#[derive(Debug)]
pub enum Answer {
    /// The new limit of the asker.
    Share(u64, Option<EacTransition>),
    NothingLeft,
    /// It is not the primary NSACF of the slice.
    NotPrimary,
}

impl NsacfContext {
    /// Set the role of exactly this S-NSSAI. Only a primary keeps a ledger, and only one that
    /// stays a distributed one its entries at the primary.
    pub fn configure_role(
        &self,
        s_nssai: &SNssai,
        role: Role,
        step: Option<u64>,
        reserved: Option<u64>,
    ) {
        self.change_quotas(|quota| {
            if quota.s_nssai != *s_nssai {
                return;
            }
            let before = std::mem::take(&mut quota.shares);
            quota.shares = match role {
                Role::Primary => Shares {
                    at_primary: AtPrimary::default(),
                    ..before
                },
                Role::Distributed if before.role == Role::Distributed => Shares {
                    at_primary: before.at_primary,
                    ..Default::default()
                },
                _ => Shares::default(),
            };
            quota.shares.reserved = reserved;
            quota.shares.role = role;
            quota.shares.configured = true;
            quota.shares.step = step;
        });
    }

    /// The limits for UEs and sessions that a distributed NSACF has from the state file. Zero
    /// when it was no distributed one before.
    pub fn restored_share(&self, s_nssai: &SNssai) -> (u64, u64) {
        let mut held = (0, 0);
        self.change_quotas(|q| {
            if q.s_nssai == *s_nssai && q.shares.role == Role::Distributed {
                held = (q.max_ues, q.max_pdu_sessions);
            }
        });
        held
    }

    /// The slices with a role in a hierarchy.
    pub fn hierarchy(&self) -> Vec<(SNssai, Role)> {
        let mut slices: Vec<(SNssai, Role)> = Vec::new();
        self.change_quotas(|q| {
            if q.shares.role() != Role::Independent {
                slices.push((q.s_nssai.clone(), q.shares.role()));
            }
        });
        slices.sort_by_key(|(s_nssai, _)| (s_nssai.sst, s_nssai.sd));
        slices
    }

    /// The S-NSSAI and the limit to name to the primary NSACF, when this is a distributed one
    /// for `s_nssai`.
    pub fn held_share(&self, s_nssai: &SNssai, counted: Counted) -> Option<(SNssai, u64)> {
        self.with_quota(s_nssai, |quota| {
            let distributed = quota.shares.role() == Role::Distributed;
            distributed.then(|| (quota.s_nssai.clone(), quota.limit(counted)))
        })?
    }

    pub fn is_primary(&self, s_nssai: &SNssai) -> bool {
        self.with_quota(s_nssai, |quota| quota.shares.role() == Role::Primary) == Some(true)
    }

    /// What this distributed NSACF has now of exactly `s_nssai`.
    pub fn held(&self, s_nssai: &SNssai, counted: Counted) -> Option<Held> {
        self.with_quota(s_nssai, |quota| {
            let distributed = quota.shares.role() == Role::Distributed;
            distributed.then(|| Held {
                limit: quota.limit(counted),
                replaced: quota.shares.replaced,
            })
        })?
    }

    /// Put the share that the primary NSACF gave in force, in the place of `held`. `None` when
    /// the limit is another one by now, or was replaced: then the answer is an old one.
    pub fn take_share(
        &self,
        s_nssai: &SNssai,
        counted: Counted,
        held: Held,
        share: u64,
    ) -> Option<Option<EacTransition>> {
        let threshold = self.eac_threshold();
        let taken = self.with_quota(s_nssai, |quota| {
            // The primary may have taken back so much that the limit is that of before.
            if quota.limit(counted) != held.limit || quota.shares.replaced != held.replaced {
                return None;
            }
            match counted {
                Counted::Ues => quota.max_ues = share,
                Counted::PduSessions => quota.max_pdu_sessions = share,
            }
            Some(update_eac(quota, threshold))
        });
        self.state_changed();
        taken.flatten()
    }

    /// The answer of a primary NSACF to `asker`, which `held` this limit for `s_nssai`. The
    /// caller writes the state file before it sends it.
    pub fn give_share(
        &self,
        s_nssai: &SNssai,
        counted: Counted,
        asker: &str,
        held: Option<u64>,
    ) -> Answer {
        let threshold = self.eac_threshold();
        let asker = (asker.to_ascii_lowercase(), s_nssai.to_key());
        let answer = self.with_quota(s_nssai, |quota| {
            if quota.shares.role() != Role::Primary {
                return Answer::NotPrimary;
            }
            match quota.give(counted, asker, held) {
                Some(share) => Answer::Share(share, update_eac(quota, threshold)),
                None => Answer::NothingLeft,
            }
        });
        answer.unwrap_or(Answer::NotPrimary)
    }

    /// Replace limits of a distributed NSACF, as its primary says. `None` when this is none for
    /// exactly `s_nssai`.
    pub fn replace_limits(
        &self,
        s_nssai: &SNssai,
        replace: impl FnOnce(&mut SliceQuota),
    ) -> Option<Option<EacTransition>> {
        let threshold = self.eac_threshold();
        let replaced = self.with_quota(s_nssai, |quota| {
            if quota.s_nssai != *s_nssai || quota.shares.role() != Role::Distributed {
                return None;
            }
            replace(quota);
            quota.shares.replaced += 1;
            Some(update_eac(quota, threshold))
        });
        self.state_changed();
        replaced.flatten()
    }

    /// For a primary NSACF that has nothing left of `s_nssai`: its S-NSSAI, how much it needs
    /// back, and the shares of all but `asker`. `None` when there are none.
    pub fn shares_to_lower(
        &self,
        s_nssai: &SNssai,
        counted: Counted,
        asker: Option<&str>,
    ) -> Option<(SNssai, u64, Vec<Given>)> {
        let asker = asker.map(|nf| (nf.to_ascii_lowercase(), s_nssai.to_key()));
        self.with_quota(s_nssai, |quota| {
            if quota.shares.role() != Role::Primary {
                return None;
            }
            let given = |((nf, slice), entry): (&(String, String), &Entry)| {
                Some(Given {
                    nf: nf.clone(),
                    s_nssai: SNssai::from_path_segment(slice)?,
                    share: entry.share,
                    answer: entry.answer,
                })
            };
            let others = quota.shares.ledger(counted).iter();
            let others =
                others.filter(|(key, entry)| Some(*key) != asker.as_ref() && entry.share > 0);
            let others: Vec<Given> = others.filter_map(given).collect();
            // After a lower limit in the configuration more is given than there is.
            let used = quota.shares.given(counted);
            let used = used.saturating_add(quota.kept(counted));
            let missing = used.saturating_sub(quota.limit(counted));
            let needed = missing.saturating_add(quota.step(counted));
            (!others.is_empty()).then(|| (quota.s_nssai.clone(), needed, others))
        })?
    }

    /// Write into the ledger that an NSACF has `now` instead of what `given` says. `None` when
    /// it got an answer meanwhile, also one with the same share: it may have that one again, after
    /// its limit was lowered.
    pub fn lower_share(
        &self,
        s_nssai: &SNssai,
        counted: Counted,
        given: &Given,
        now: u64,
    ) -> Option<Option<EacTransition>> {
        let threshold = self.eac_threshold();
        let lowered = self.with_quota(s_nssai, |quota| {
            let key = (given.nf.clone(), given.s_nssai.to_key());
            let ledger = quota.shares.ledger_mut(counted);
            let entry = ledger.get_mut(&key)?;
            if entry.answer != given.answer || now >= entry.share {
                return None;
            }
            entry.share = now;
            if now == 0 {
                ledger.remove(&key);
            }
            Some(update_eac(quota, threshold))
        });
        self.state_changed();
        lowered.flatten()
    }
}
