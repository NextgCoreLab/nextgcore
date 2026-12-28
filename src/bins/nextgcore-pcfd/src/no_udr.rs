//! Policies that are made without a UDR (#3607). `pcf.policy.udr_required` does not refuse them
//! when the NRF says that there is none, so the log has to tell the operator, and not once for
//! each session.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Why there is no UDR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// The NRF lists none with the policy data of UEs, or did so last.
    NoneListed,
    /// The NRF does not answer, and no UDR is known.
    NrfSilent,
}

/// Since the last UDR.
#[derive(Debug, Default)]
struct Without {
    told: Vec<Why>,
    reads: u64,
}

impl Without {
    /// One more read got the local default. Whether that is news.
    fn one_more(&mut self, why: Why) -> bool {
        self.reads += 1;
        let is_news = !self.told.contains(&why);
        if is_news {
            self.told.push(why);
        }
        is_news
    }

    /// There is a UDR again. How many reads went without one.
    fn over(&mut self) -> u64 {
        std::mem::take(self).reads
    }
}

static WITHOUT: Mutex<Without> = Mutex::new(Without {
    told: Vec::new(),
    reads: 0,
});

fn without() -> MutexGuard<'static, Without> {
    WITHOUT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A policy is made from the local default. `details` is what happened.
pub(crate) fn default_is_used(why: Why, details: &str) {
    if without().one_more(why) {
        log::warn!("{details}. {}", consequence(why));
    } else {
        log::debug!("{details}; local default");
    }
}

fn consequence(why: Why) -> &'static str {
    match why {
        Why::NoneListed => {
            "Until the NRF lists a UDR, policies are made from the local default, without the \
             policy data of the subscriber. pcf.policy.udr_required does not refuse them: it is \
             for an NRF that does not answer"
        }
        Why::NrfSilent => {
            "Until it is found, policies are made from the local default, without the policy data \
             of the subscriber (pcf.policy.udr_required: false)"
        }
    }
}

/// A UDR is found.
pub(crate) fn is_over() {
    let reads = without().over();
    if reads > 0 {
        log::info!("There is a UDR again. {reads} reads of policy data were without one");
    }
}

/// As at the start.
pub(crate) fn forget() {
    without().over();
}

/// What was warned of since the last UDR.
#[cfg(test)]
pub(crate) fn told() -> Vec<Why> {
    without().told.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_told_once_until_there_is_a_udr_3607() {
        let mut without = Without::default();
        assert!(without.one_more(Why::NoneListed));
        assert!(!without.one_more(Why::NoneListed));
        assert!(without.one_more(Why::NrfSilent), "another reason");
        assert!(!without.one_more(Why::NoneListed));
        assert!(!without.one_more(Why::NrfSilent));
        assert_eq!(without.over(), 5);
        assert_eq!(without.over(), 0);
        assert!(without.one_more(Why::NoneListed), "it is gone again");
    }

    #[test]
    fn the_warning_names_the_setting_3607() {
        for why in [Why::NoneListed, Why::NrfSilent] {
            assert!(consequence(why).contains("pcf.policy.udr_required"));
        }
    }
}
