//! Revalidation of the PCF's policy (#2727, TS 29.512 §4.2.2.4, §4.2.3.4 and §4.2.4.3).
//!
//! With the trigger `RE_TIMEOUT` and a `revalidationTime`, the SMF asks the PCF for the
//! policy before that time: `smf.policy.revalidation_lead_seconds` before it, or halfway to
//! it when it is nearer than twice that. The time is in the binding, so that it survives a
//! restart; one that passed meanwhile is asked for at once.
//!
//! Many sessions may have the same time, and all may be overdue after a restart: each asks a
//! random while earlier, and at most [`MAX_AT_THE_PCF`] requests are open at a time.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nextgcore_core::rand::nextgcore_random32;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::{apply_pcf_update_answer, lookup_policy_binding, session_modification, smf_self};

pub(crate) const DEFAULT_LEAD_SECONDS: u32 = 10;
static LEAD_SECONDS: AtomicU32 = AtomicU32::new(DEFAULT_LEAD_SECONDS);
const WHAT: &str = "revalidation request";
/// The wall clock may be set while a timer runs.
const LONGEST_SLEEP: Duration = Duration::from_secs(300);
/// After all attempts of an update failed.
const WHILE_THE_PCF_IS_AWAY: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(60)
};

/// The requests of all sessions that may wait for an answer of the PCF at the same time.
pub(crate) const MAX_AT_THE_PCF: usize = 32;
static AT_THE_PCF: Semaphore = Semaphore::const_new(MAX_AT_THE_PCF);

pub(crate) fn set_lead(seconds: u32) {
    LEAD_SECONDS.store(seconds, Relaxed);
}

fn now_ms() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_millis() as i64)
}

fn at_ms(time: &str) -> Option<i64> {
    nextgcore_sbi::datetime::rfc3339_to_epoch_signed(time)?.checked_mul(1000)
}

/// When to ask for the policy that is to be asked for before `at`: at the latest `lead` before
/// it, or halfway to it, and up to another `lead`, or half of what is left, earlier, as `random`
/// says.
fn due_ms(at: i64, now: i64, lead: i64, random: u32) -> i64 {
    let latest = (at - lead).max(now + (at - now) / 2);
    let spread = lead.min((latest - now) / 2).max(0);
    latest - i64::from(random) % (spread + 1)
}

fn due(at: i64, now: i64) -> i64 {
    let lead = i64::from(LEAD_SECONDS.load(Relaxed)) * 1000;
    due_ms(at, now, lead, nextgcore_random32())
}

/// [`WHILE_THE_PCF_IS_AWAY`], and up to half of it more.
fn while_the_pcf_is_away(random: u32) -> Duration {
    WHILE_THE_PCF_IS_AWAY
        + WHILE_THE_PCF_IS_AWAY.mul_f64(f64::from(random) / f64::from(u32::MAX) / 2.0)
}

/// A decision was stored, onto one with the time `before`.
pub(crate) fn decided(sm_context_ref: &str, before: Option<&str>) {
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let time = binding.pcc_decisions.revalidation_time;
    let Some(time) = time.filter(|t| Some(t.as_str()) != before) else {
        return;
    };
    let now = now_ms();
    // Also what ends an exchange with a PCF that answers each request with the same time.
    match at_ms(&time) {
        Some(at) if at - now >= 1000 => start(sm_context_ref, due(at, now)),
        _ => {
            log::warn!(
                "ref={sm_context_ref}: the revalidation time {time:?} of the PCF is not in the \
                 future; ignored"
            );
            forget(sm_context_ref, None);
        }
    }
}

/// After a restart: the timers of the restored sessions.
pub(crate) fn restored() {
    let times: Vec<(String, i64)> = {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let Ok(bindings) = ctx.policy_bindings.read() else {
            return;
        };
        let time = |b: &crate::context::PolicyBinding| {
            at_ms(b.pcc_decisions.revalidation_time.as_deref()?)
        };
        let all = bindings.iter();
        all.filter_map(|(r, b)| Some((r.clone(), time(b)?)))
            .collect()
    };
    let now = now_ms();
    for (r, at) in times {
        start(&r, due(at, now));
    }
}

/// The time was used, or cannot be. Of the timer `timer` only, when that is given.
fn forget(sm_context_ref: &str, timer: Option<u64>) {
    session_modification::update_binding(sm_context_ref, |b| {
        if timer.is_none_or(|t| b.revalidation_timer == t) {
            b.pcc_decisions.revalidation_time = None;
        }
    });
}

/// Start the timer of a session in place of the one it has.
fn start(sm_context_ref: &str, due: i64) {
    static TIMERS: AtomicU64 = AtomicU64::new(1);
    let timer = TIMERS.fetch_add(1, Relaxed);
    {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let Ok(mut bindings) = ctx.policy_bindings.write() else {
            return;
        };
        let Some(b) = bindings.get_mut(sm_context_ref) else {
            return;
        };
        b.revalidation_timer = timer;
    }
    tokio::spawn(run(sm_context_ref.to_string(), timer, due));
}

async fn run(r: String, timer: u64, due: i64) {
    let running = |b: &crate::context::PolicyBinding| {
        b.revalidation_timer == timer && b.pcc_decisions.revalidation_time.is_some()
    };
    loop {
        let Some(binding) = lookup_policy_binding(&r).filter(running) else {
            return;
        };
        let left = Duration::from_millis((due - now_ms()).max(0) as u64);
        if !left.is_zero() {
            tokio::time::sleep(left.min(LONGEST_SLEEP)).await;
            continue;
        }
        let Some(association) = binding.sm_policy() else {
            return;
        };
        let body = |b: &crate::context::PolicyBinding| {
            running(b).then(|| json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] }))
        };
        match crate::send_pcf_update(&r, &association, WHAT, Some(&AT_THE_PCF), body).await {
            None => return,
            // Before the answer is applied, which may have the next time.
            Some(Ok(answer)) => {
                forget(&r, Some(timer));
                return apply_pcf_update_answer(&r, answer, WHAT).await;
            }
            Some(Err(crate::Refused(true))) => return forget(&r, Some(timer)),
            Some(Err(crate::Refused(false))) => {
                tokio::time::sleep(while_the_pcf_is_away(nextgcore_random32())).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_requests_are_spread_before_the_lead_2727() {
        let (now, lead) = (1_000_000, 10_000);
        let earliest_and_latest = |left: i64| {
            let due: Vec<i64> = (0..=20_000)
                .map(|random| due_ms(now + left, now, lead, random) - now)
                .collect();
            (*due.iter().min().unwrap(), *due.iter().max().unwrap())
        };
        assert_eq!(earliest_and_latest(3_600_000), (3_580_000, 3_590_000));
        // Nearer than twice the lead: halfway, and not before a quarter.
        assert_eq!(earliest_and_latest(8_000), (2_000, 4_000));
        assert_eq!(due_ms(now + 3_600_000, now, 0, u32::MAX), now + 3_600_000);
        // One that passed is due.
        assert!(due_ms(now - 5_000, now, lead, u32::MAX) <= now);
        assert!(due_ms(0, now, lead, 7) <= now);

        let away = WHILE_THE_PCF_IS_AWAY;
        assert_eq!(while_the_pcf_is_away(0), away);
        assert_eq!(while_the_pcf_is_away(u32::MAX), away + away / 2);
    }
}
