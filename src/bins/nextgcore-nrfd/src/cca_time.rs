//! The times of a client credentials assertion (CCA): it "shall include" an
//! issue time and an expiry (TS 33.501 §13.3.8.2), and the NRF validates both
//! (§13.3.8.3).

use serde_json::Value;

/// How far the clock of an NF may differ from this NRF's, for an `iat` in the
/// future and an `exp` in the past alike.
pub const CCA_CLOCK_SKEW_SECS: u64 = 60;

/// Default of `nrf.sbi.oauth2.cca_max_lifetime`. The specifications name no
/// value; the CCAs of our own NFs live 60 s.
pub const CCA_MAX_LIFETIME_SECS: u64 = 600;

/// The check of the times that a CCA failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcaTimeFault {
    NoIssueTime,
    IssuedInFuture,
    NoExpiry,
    Expired,
    ExpiryNotAfterIssue,
    LifetimeOverLimit,
}

impl CcaTimeFault {
    /// The check in words. It quotes nothing of the assertion.
    pub fn describe(self) -> &'static str {
        match self {
            Self::NoIssueTime => "its iat is missing or not a number",
            Self::IssuedInFuture => "its iat is in the future",
            Self::NoExpiry => "its exp is missing or not a number",
            Self::Expired => "it has expired",
            Self::ExpiryNotAfterIssue => "its exp is not after its iat",
            Self::LifetimeOverLimit => "its lifetime is over nrf.sbi.oauth2.cca_max_lifetime",
        }
    }
}

/// Check `iat` and `exp` of `claims` at `now`, for a lifetime of at most
/// `max_lifetime` seconds. The clock tolerance does not lengthen that lifetime.
pub fn check_cca_times(claims: &Value, now: u64, max_lifetime: u64) -> Result<(), CcaTimeFault> {
    let time = |name: &str| claims.get(name).and_then(Value::as_u64);
    let iat = time("iat").ok_or(CcaTimeFault::NoIssueTime)?;
    if iat > now.saturating_add(CCA_CLOCK_SKEW_SECS) {
        return Err(CcaTimeFault::IssuedInFuture);
    }
    let exp = time("exp").ok_or(CcaTimeFault::NoExpiry)?;
    if exp.saturating_add(CCA_CLOCK_SKEW_SECS) <= now {
        return Err(CcaTimeFault::Expired);
    }
    match exp.checked_sub(iat) {
        None | Some(0) => Err(CcaTimeFault::ExpiryNotAfterIssue),
        Some(lifetime) if lifetime > max_lifetime => Err(CcaTimeFault::LifetimeOverLimit),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_times_of_a_cca_are_checked_2703() {
        const NOW: u64 = 1_000_000;
        let check = |claims: Value| check_cca_times(&claims, NOW, 600);
        for (claims, expected) in [
            (json!({"iat": NOW, "exp": NOW + 60}), Ok(())),
            (json!({"iat": NOW, "exp": NOW + 600}), Ok(())),
            (
                json!({"iat": NOW, "exp": NOW + 601}),
                Err(CcaTimeFault::LifetimeOverLimit),
            ),
            // The tolerance is for the clocks only.
            (
                json!({"iat": NOW + 60, "exp": NOW + 661}),
                Err(CcaTimeFault::LifetimeOverLimit),
            ),
            (json!({"iat": NOW}), Err(CcaTimeFault::NoExpiry)),
            (
                json!({"iat": NOW, "exp": (NOW + 60).to_string()}),
                Err(CcaTimeFault::NoExpiry),
            ),
            (json!({"iat": NOW, "exp": -1}), Err(CcaTimeFault::NoExpiry)),
            (
                json!({"iat": NOW, "exp": 1_000_060.5}),
                Err(CcaTimeFault::NoExpiry),
            ),
            (json!({"iat": NOW - 100, "exp": NOW - 59}), Ok(())),
            (
                json!({"iat": NOW - 100, "exp": NOW - 60}),
                Err(CcaTimeFault::Expired),
            ),
            (
                json!({"iat": NOW, "exp": NOW}),
                Err(CcaTimeFault::ExpiryNotAfterIssue),
            ),
            (
                json!({"iat": NOW + 30, "exp": NOW + 10}),
                Err(CcaTimeFault::ExpiryNotAfterIssue),
            ),
            (json!({"iat": NOW + 60, "exp": NOW + 120}), Ok(())),
            (
                json!({"iat": NOW + 61, "exp": NOW + 120}),
                Err(CcaTimeFault::IssuedInFuture),
            ),
            (json!({"exp": NOW + 60}), Err(CcaTimeFault::NoIssueTime)),
            (
                json!({"iat": NOW, "exp": u64::MAX}),
                Err(CcaTimeFault::LifetimeOverLimit),
            ),
        ] {
            assert_eq!(check(claims.clone()), expected, "{claims}");
        }
    }
}
