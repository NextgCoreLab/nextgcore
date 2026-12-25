//! What each associated CP function provisioned for itself (#2760).
//!
//! GTP-U path QoS monitoring and N6 delay measurement are provisioned with an
//! association (TS 29.244 §5.24.5.2, §5.33.8.2) and reported to the CP function that
//! asked. With several associations, one CP function's Setup or Release must leave
//! what another one provisioned alone, so each has a monitor of its own.

use std::collections::BTreeMap;

/// A CP function's Node ID IE value, as sent: what identifies its association
/// (TS 29.244 §5.8.1, §6.2.6.2.2).
pub type CpNodeId = Vec<u8>;

/// One `M` for each CP function that has provisioned something.
#[derive(Debug, Default)]
pub struct PerCp<M> {
    /// What a CP function's `M` starts as.
    initial: M,
    by_cp: BTreeMap<CpNodeId, M>,
}

impl<M: Clone> PerCp<M> {
    /// The `M` of the CP function `cp`, made when it has none.
    pub fn of(&mut self, cp: &[u8]) -> &mut M {
        self.by_cp
            .entry(cp.to_vec())
            .or_insert_with(|| self.initial.clone())
    }

    /// Forget what `cp` provisioned: its association is gone.
    pub fn remove(&mut self, cp: &[u8]) {
        self.by_cp.remove(cp);
    }

    /// Change every `M`, present and future.
    pub fn set_all(&mut self, f: impl Fn(&mut M)) {
        f(&mut self.initial);
        self.by_cp.values_mut().for_each(f);
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&CpNodeId, &mut M)> {
        self.by_cp.iter_mut()
    }

    pub fn values(&self) -> impl Iterator<Item = &M> {
        self.by_cp.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_cp_function_has_its_own_2760() {
        let mut all: PerCp<Vec<u8>> = PerCp::default();
        all.of(b"a").push(1);
        all.of(b"b").push(2);
        all.set_all(|m| m.push(9));
        assert_eq!(
            (all.of(b"a").clone(), all.of(b"b").clone()),
            (vec![1, 9], vec![2, 9])
        );
        assert_eq!(all.of(b"c"), &vec![9], "one made later has it too");
        all.remove(b"a");
        assert_eq!(all.values().count(), 2);
        assert_eq!(all.of(b"b"), &vec![2, 9], "the other one stays");
    }
}
