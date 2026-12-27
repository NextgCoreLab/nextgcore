use super::*;
use crate::shares::{Answer, Role};

#[test]
fn half_of_what_is_not_used_comes_back_and_the_last_one_too_3008() {
    assert_eq!(portions(&[10, 0, 40], 3), [0, 0, 3]);
    assert_eq!(portions(&[10, 0, 40], 22), [2, 0, 20]);
    assert_eq!(portions(&[10, 1, 40], 100), [5, 1, 20]);
    assert_eq!(portions(&[7], u64::MAX), [4]);
    assert!(portions(&[], 5).is_empty());
}

#[test]
fn the_own_address_is_a_uri_3008() {
    let uri = |host| uri_of(UriScheme::Https, host, 7813);
    assert_eq!(uri("nsacf.example"), "https://nsacf.example:7813");
    assert_eq!(uri("2001:db8::1"), "https://[2001:db8::1]:7813");
    assert_eq!(uri("[2001:db8::1]"), "https://[2001:db8::1]:7813");
}

const A: &str = "AAAAAAAA-3008-4000-8000-00000000000A";
const B: &str = "bbbbbbbb-3008-4000-8000-00000000000b";

fn slice(sd: Option<u32>) -> SNssai {
    SNssai::new(1, sd)
}

fn primary(limit: u64, step: u64, reserved: u64) -> crate::NsacfContext {
    let mut ctx = crate::NsacfContext::new();
    ctx.init(8);
    ctx.quota_configure(slice(None), limit, limit, Default::default());
    ctx.configure_role(&slice(None), Role::Primary, Some(step), Some(reserved));
    ctx
}

fn give(ctx: &crate::NsacfContext, s_nssai: &SNssai, nf: &str) -> bool {
    let answer = ctx.give_share(s_nssai, Counted::Ues, nf, None);
    matches!(answer, Answer::Share(..))
}

#[test]
fn the_shares_of_others_and_how_much_is_missing_3008() {
    let ctx = primary(10, 4, 2);
    let with_sd = slice(Some(0x00ab));
    let ues = Counted::Ues;
    assert_eq!(ctx.shares_to_lower(&with_sd, ues, Some(B)), None);
    assert!(give(&ctx, &with_sd, A) && give(&ctx, &slice(None), B));
    let shares = |asker| {
        let (s_nssai, needed, shares) = ctx.shares_to_lower(&slice(None), ues, asker).unwrap();
        assert_eq!((s_nssai, needed), (slice(None), 4));
        let of = |given: Given| (given.nf, given.s_nssai, given.share);
        shares.into_iter().map(of).collect::<Vec<_>>()
    };
    let given = |nf: &str, s_nssai: &SNssai| (nf.to_ascii_lowercase(), s_nssai.clone(), 4);
    // It is named to A as A has it, with the SD.
    let of_a = given(A, &with_sd);
    assert_eq!(shares(Some(B)), std::slice::from_ref(&of_a));
    assert_eq!(shares(None), [of_a, given(B, &slice(None))]);
    assert_eq!(
        ctx.shares_to_lower(&with_sd, Counted::PduSessions, None),
        None
    );

    // After a lower limit, what is given too much has to come back too.
    ctx.quota_configure(slice(None), 7, 7, Default::default());
    let needed = ctx.shares_to_lower(&slice(None), ues, None).unwrap().1;
    assert_eq!(needed, 4 + 3);
    ctx.configure_role(&slice(None), Role::Distributed, None, None);
    assert_eq!(ctx.shares_to_lower(&slice(None), ues, None), None);
}

/// It keeps the ledger, and has no part in the hierarchy.
#[test]
fn a_slice_that_is_only_in_the_state_file_takes_nothing_back_3008() {
    let ctx = primary(10, 4, 0);
    let own = slice(None);
    assert!(give(&ctx, &own, A));
    ctx.with_quota(&own, |quota| {
        let mut state = json!({});
        quota.shares.save(&mut state);
        quota.shares = crate::shares::Shares::load(&state);
        assert_eq!(quota.own_limit(Counted::Ues), 6);
    });
    assert_eq!(ctx.shares_to_lower(&own, Counted::Ues, None), None);
}

#[test]
fn the_ledger_is_lowered_only_from_what_was_seen_3008() {
    let ctx = primary(10, 4, 0);
    let (own, ues) = (slice(None), Counted::Ues);
    assert!(give(&ctx, &own, A));
    let seen = ctx.shares_to_lower(&own, ues, None).unwrap().2.remove(0);
    assert!(ctx.lower_share(&own, ues, &seen, 4).is_none(), "not less");
    // It got more meanwhile.
    assert!(give(&ctx, &own, A));
    assert!(ctx.lower_share(&own, ues, &seen, 2).is_none());
    let seen = ctx.shares_to_lower(&own, ues, None).unwrap().2.remove(0);
    assert_eq!(seen.share, 8);
    // It got the same share again: its limit was lower when it asked.
    let again = ctx.give_share(&own, ues, A, Some(5));
    assert!(matches!(again, Answer::Share(8, _)), "{again:?}");
    assert!(ctx.lower_share(&own, ues, &seen, 5).is_none());
    let seen = ctx.shares_to_lower(&own, ues, None).unwrap().2.remove(0);
    assert!(ctx.lower_share(&own, ues, &seen, 0).is_some());
    assert_eq!(ctx.shares_to_lower(&own, ues, None), None);
}

/// The primary gave 6 instead of 3, and took 3 back before that answer arrived.
#[test]
fn an_answer_from_before_the_limit_was_replaced_is_not_taken_3008() {
    let ctx = primary(3, 1, 0);
    let (own, ues) = (slice(None), Counted::Ues);
    assert!(ctx.replace_limits(&own, |_| ()).is_none(), "a primary");
    ctx.configure_role(&own, Role::Distributed, None, None);
    let held = ctx.held(&own, ues).unwrap();
    assert!(ctx.replace_limits(&slice(Some(1)), |_| ()).is_none());
    let same = |quota: &mut crate::SliceQuota| quota.max_ues = 3;
    assert!(ctx.replace_limits(&own, same).is_some());
    assert!(ctx.take_share(&own, ues, held, 6).is_none());
    let held = ctx.held(&own, ues).unwrap();
    assert!(ctx.take_share(&own, ues, held, 6).is_some());
}
