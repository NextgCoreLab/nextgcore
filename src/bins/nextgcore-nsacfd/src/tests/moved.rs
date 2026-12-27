//! #3008: the entries of a distributed NSACF at the primary one.

use super::*;
use crate::shares::Role;
use crate::{AccessType, ReleaseOutcome};

const FIRST: &str = "amf-1";
const SECOND: &str = "amf-2";

fn key(supi: &str, nf: &str) -> (String, String) {
    (supi.to_string(), nf.to_string())
}

fn on(access: AccessType) -> AccessSet {
    AccessSet::single(access)
}

fn owed(accesses: AccessSet, since: u64) -> Owed {
    Owed { accesses, since }
}

#[test]
fn an_entry_is_of_one_ue_and_one_nf_3008() {
    let mut at = AtPrimary::default();
    at.keep(key("imsi-1", FIRST), on(AccessType::ThreeGpp));
    assert!(at.knows("imsi-1"));
    assert!(!at.knows("imsi-") && !at.knows("imsi-10") && !at.knows("imsi-0"));
    // The only one is meant whoever asks.
    assert_eq!(at.registered_by("imsi-1", SECOND).as_deref(), Some(FIRST));
    at.keep(key("imsi-1", SECOND), on(AccessType::ThreeGpp));
    assert_eq!(at.registered_by("imsi-1", SECOND).as_deref(), Some(SECOND));
    assert_eq!(at.registered_by("imsi-1", FIRST).as_deref(), Some(FIRST));
    assert_eq!(at.registered_by("imsi-1", "amf-3"), None);
    assert_eq!(at.registered_by("imsi-2", FIRST), None);
}

#[test]
fn what_is_owed_ends_with_a_new_entry_3008() {
    let mut at = AtPrimary::default();
    let ue = || key("imsi-1", FIRST);
    at.keep(ue(), AccessSet::all());
    at.owe(ue(), on(AccessType::NonThreeGpp), 5);
    assert_eq!(at.accesses(&ue()), on(AccessType::ThreeGpp));
    assert_eq!(
        at.owed.get(&ue()),
        Some(&owed(on(AccessType::NonThreeGpp), 5))
    );
    at.owe(ue(), on(AccessType::ThreeGpp), 7);
    assert!(!at.knows("imsi-1"));
    assert_eq!(at.owed.get(&ue()), Some(&owed(AccessSet::all(), 7)));
    at.keep(ue(), AccessSet::all());
    assert!(at.owed.is_empty());
    // Nothing of nothing.
    at.owe(key("imsi-2", FIRST), AccessSet::empty(), 9);
    assert!(at.owed.is_empty());
}

fn distributed(slice: &SNssai) -> NsacfContext {
    let mut ctx = NsacfContext::new();
    ctx.init(8);
    ctx.quota_add(slice.clone(), 0, 0).unwrap();
    ctx.configure_role(slice, Role::Distributed, None, None);
    ctx
}

#[test]
fn the_state_file_has_the_entries_3008() {
    let mut at = AtPrimary::default();
    let mut quota = json!({});
    at.save(&mut quota);
    assert_eq!(quota, json!({}));
    at.keep(key("imsi-1", FIRST), AccessSet::all());
    at.owe(key("imsi-2", SECOND), on(AccessType::NonThreeGpp), 11);
    at.save(&mut quota);
    let read = AtPrimary::load(&quota);
    assert_eq!((&read.kept, &read.owed), (&at.kept, &at.owed));
}

#[test]
fn only_a_distributed_nsacf_has_entries_elsewhere_3008() {
    let slice = SNssai::new(1, None);
    let ctx = distributed(&slice);
    let enter = |at: &mut AtPrimary| at.owe(key("imsi-1", FIRST), AccessSet::all(), 1);
    ctx.change_at_primary(&slice, enter);
    assert_eq!(ctx.owed(), [(slice.clone(), key("imsi-1", FIRST))]);
    // The same role again, as after a restart.
    ctx.configure_role(&slice, Role::Distributed, None, None);
    assert_eq!(ctx.owed().len(), 1);
    ctx.configure_role(&slice, Role::Primary, None, None);
    assert!(ctx.owed().is_empty());
    assert!(ctx.at_primary(&slice, |_| ()).is_none());
    ctx.configure_role(&slice, Role::Distributed, None, None);
    assert!(ctx.owed().is_empty(), "and it does not come back");
}

/// A DECREASE that another NSACF passes on ends no entry of another AMF.
#[test]
fn the_primary_releases_the_entry_of_the_named_nf_only_3008() {
    let slice = SNssai::new(1, None);
    let mut ctx = NsacfContext::new();
    ctx.init(8);
    ctx.quota_add(slice.clone(), 5, 5).unwrap();
    let all = AccessSet::all();
    ctx.admit_ue(&slice, FIRST, "imsi-1", all);
    let release = |nf, accesses| ctx.release_ue_of(&slice, nf, "imsi-1", accesses);
    assert_eq!(release(SECOND, all), ReleaseOutcome::MemberAbsent);
    assert_eq!(ctx.ue_accesses(&slice, "imsi-1"), all);
    let one = on(AccessType::ThreeGpp);
    assert_eq!(release(FIRST, one), ReleaseOutcome::AccessReleased);
    assert_eq!(release(FIRST, all), ReleaseOutcome::Released(None));
}

#[test]
fn the_oldest_releases_are_given_up_3008() {
    let mut at = AtPrimary::default();
    let owe = |at: &mut AtPrimary, n: usize, since| {
        at.owe(key(&format!("imsi-{n}"), FIRST), AccessSet::all(), since);
    };
    // Too old, and just not.
    owe(&mut at, 0, 1000);
    owe(&mut at, 1, 1001);
    assert_eq!(at.give_up(1000 + TOO_OLD), (1, 0));
    assert_eq!(at.owed.keys().collect::<Vec<_>>(), [&key("imsi-1", FIRST)]);
    // A clock that was set back gives up nothing.
    assert_eq!(at.give_up(0), (0, 0));

    // The first ones by name are the newest here.
    for n in 1..=MOST + 2 {
        owe(&mut at, n, 50_000 - n as u64);
    }
    assert_eq!(at.give_up(50_000), (0, 2));
    assert_eq!(at.owed.len(), MOST);
    let there = |n: usize| at.owed.contains_key(&key(&format!("imsi-{n}"), FIRST));
    assert!(there(1) && there(MOST) && !there(MOST + 1) && !there(MOST + 2));
}
