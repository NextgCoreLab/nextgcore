//! Truth association (nextgsim#469 plan §7 item 5), demo-gated: the
//! simulator's ground truth exists only in the demo.
//!
//! An Object Id is **associated with truth** when it has at least `M`
//! truth-matched epochs. An epoch is one reported set of objects together
//! with the truth position the caller matched to it. An object matches the
//! truth in an epoch when the truth lies inside its position gate:
//! `(truth − p)ᵀ P_pos⁻¹ (truth − p) ≤ 25`, the same 25 as the association
//! gate.
//!
//! - **The drone** is the associated object with the most matched epochs
//!   (ties go to the lower Object Id).
//! - **Ghosts** are every other confirmed object, including one that matched
//!   the truth fewer than `M` times. They are reported, not failed.
//!
//! [`TRUTH_ASSOCIATION_M`] comes from the C4a2 calibration (plan §7 item 5).
//! C4a2's replay and C5's runtime validation both call
//! [`truth_association`], so the two cannot diverge.

use std::collections::BTreeMap;

use super::linalg::V3;
use super::ObjectEstimate;

/// The truth gate on the squared Mahalanobis distance (3 dof).
pub const TRUTH_GATE_D2: f64 = 25.0;

/// The truth-association threshold `M`.
///
/// The plan's rule (the smallest `M` that an honest ghost reaches in at most
/// 3 of 10 000 replays) gives 1: in the calibration no ghost ever matched the
/// truth. Ghosts there are multipath copies mirrored below ground and false
/// alarms spread over the coverage sphere. `M` is 10 (the plan's expected
/// value), so a ghost that matches the truth for a few epochs in a live run
/// still cannot make a second associated Object Id. The drone matches about
/// 120 epochs in a story run, so 10 costs it nothing.
pub const TRUTH_ASSOCIATION_M: u32 = 10;

/// One reported epoch: the confirmed objects as reported, and the truth the
/// caller matched to it (`None` when no truth sample was close enough in
/// time).
#[derive(Debug, Clone, PartialEq)]
pub struct ReportedEpoch {
    pub t_ms: u64,
    pub objects: Vec<ObjectEstimate>,
    pub truth: Option<V3>,
}

/// The association of a run's objects with the truth.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TruthAssociation {
    /// The drone's Object Id, if any object is associated.
    pub drone: Option<u64>,
    /// Every Object Id associated with the truth (≥ `M` matched epochs),
    /// ascending. "Exactly one Object Id associated with truth" is
    /// `associated.len() == 1`.
    pub associated: Vec<u64>,
    /// Every other Object Id seen in any epoch, ascending.
    pub ghosts: Vec<u64>,
    /// The truth-matched epoch count of every Object Id seen.
    pub matched: BTreeMap<u64, u32>,
}

/// Whether the truth lies inside the object's position gate. A singular
/// covariance matches nothing.
pub fn truth_matched(object: &ObjectEstimate, truth: &V3) -> bool {
    object
        .ellipsoid
        .mahalanobis2(truth)
        .is_some_and(|d2| d2 <= TRUTH_GATE_D2)
}

/// The association of every object seen in `epochs` with the truth, at
/// threshold `m` (normally [`TRUTH_ASSOCIATION_M`]).
pub fn truth_association(epochs: &[ReportedEpoch], m: u32) -> TruthAssociation {
    let mut matched: BTreeMap<u64, u32> = BTreeMap::new();
    for e in epochs {
        for o in &e.objects {
            let n = matched.entry(o.object_id).or_insert(0);
            if e.truth.as_ref().is_some_and(|t| truth_matched(o, t)) {
                *n += 1;
            }
        }
    }
    association_from(matched, m)
}

/// The association from each Object Id's truth-matched epoch count, at
/// threshold `m`: [`truth_association`]'s rule, for a caller that keeps the
/// counts as epochs arrive (C5's runtime validation) instead of the epochs.
pub fn association_from(matched: BTreeMap<u64, u32>, m: u32) -> TruthAssociation {
    let associated: Vec<u64> = matched
        .iter()
        .filter(|&(_, &n)| n >= m.max(1))
        .map(|(&id, _)| id)
        .collect();
    let ghosts = matched
        .keys()
        .filter(|id| !associated.contains(id))
        .copied()
        .collect();
    // The most matched epochs wins; BTreeMap order makes the lower id win a tie.
    let drone = associated
        .iter()
        .copied()
        .fold(None::<u64>, |best, id| match best {
            Some(b) if matched[&b] >= matched[&id] => Some(b),
            _ => Some(id),
        });
    TruthAssociation {
        drone,
        associated,
        ghosts,
        matched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker::ellipsoid::Ellipsoid95;

    /// An object at `p` with a 1 m σ on every axis: d² is the squared
    /// distance in metres.
    fn obj(id: u64, p: V3) -> ObjectEstimate {
        let mut cov = [[0.0; 6]; 6];
        for (i, row) in cov.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        let c3 = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
        ObjectEstimate {
            object_id: id,
            t_ms: 0,
            last_detection_ms: 0,
            position_enu_m: p,
            velocity_enu_mps: [0.0; 3],
            cov,
            ellipsoid: Ellipsoid95 { center: p, cov: c3 },
        }
    }

    fn epoch(t_ms: u64, objects: Vec<ObjectEstimate>, truth: Option<V3>) -> ReportedEpoch {
        ReportedEpoch {
            t_ms,
            objects,
            truth,
        }
    }

    #[test]
    fn the_truth_gate_is_d2_25_inclusive() {
        let o = obj(1, [0.0, 0.0, 0.0]);
        assert!(truth_matched(&o, &[5.0, 0.0, 0.0]));
        assert!(truth_matched(&o, &[3.0, 0.0, 4.0]));
        assert!(!truth_matched(&o, &[5.001, 0.0, 0.0]));
        let mut singular = o;
        singular.ellipsoid.cov = [[0.0; 3]; 3];
        assert!(!truth_matched(&singular, &[0.0, 0.0, 0.0]));
    }

    #[test]
    fn the_drone_has_the_most_matched_epochs_and_the_rest_are_ghosts() {
        let truth = [10.0, 0.0, 30.0];
        let mut epochs = Vec::new();
        for k in 0..12u64 {
            let mut objects = vec![obj(4, [10.5, 0.0, 30.0])];
            if k < 11 {
                objects.push(obj(2, [11.0, 0.0, 30.0]));
            }
            // A ghost 8 m below: never matched.
            objects.push(obj(7, [10.0, 0.0, 22.0]));
            // A ghost that matches twice, then wanders off.
            objects.push(obj(9, if k < 2 { truth } else { [40.0, 0.0, 30.0] }));
            epochs.push(epoch(k * 1000, objects, Some(truth)));
        }
        // An epoch with no truth matches nothing.
        epochs.push(epoch(12_000, vec![obj(4, truth), obj(11, truth)], None));

        let a = truth_association(&epochs, 10);
        assert_eq!(a.drone, Some(4));
        assert_eq!(a.associated, vec![2, 4]);
        assert_eq!(a.ghosts, vec![7, 9, 11]);
        assert_eq!(
            a.matched.into_iter().collect::<Vec<_>>(),
            vec![(2, 11), (4, 12), (7, 0), (9, 2), (11, 0)]
        );

        let a = truth_association(&epochs, 12);
        assert_eq!((a.drone, a.associated), (Some(4), vec![4]));
        let a = truth_association(&epochs, 13);
        assert_eq!((a.drone, a.associated.len()), (None, 0));
        assert_eq!(a.ghosts, vec![2, 4, 7, 9, 11]);
    }

    #[test]
    fn a_tie_goes_to_the_lower_object_id_and_m_0_acts_as_1() {
        let truth = [0.0, 0.0, 0.0];
        let epochs: Vec<_> = (0..3)
            .map(|k| epoch(k, vec![obj(8, truth), obj(5, truth)], Some(truth)))
            .collect();
        assert_eq!(truth_association(&epochs, 3).drone, Some(5));
        let a = truth_association(&[epoch(0, vec![obj(3, [9.0, 0.0, 0.0])], Some(truth))], 0);
        assert_eq!((a.drone, a.ghosts), (None, vec![3]));
        assert_eq!(truth_association(&[], 10), TruthAssociation::default());
    }
}
