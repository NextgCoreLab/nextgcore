//! #3018: when a T8 monitoring subscription ends by itself (TS 29.122 §4.4.2.3): at its
//! `monitorExpireTime`, or after `maximumNumberOfReports` reports.

use serde_json::Value;

/// The limits of one subscription. A Nnef_EventExposure one, and one stored before
/// #3018, has none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportLimits {
    /// `monitorExpireTime`, in UNIX seconds.
    pub expires_at: Option<u64>,
    /// `maximumNumberOfReports`.
    pub max_reports: Option<u32>,
}

impl ReportLimits {
    /// The limits in a T8 request body. "At least one of "maximumNumberOfReports" or
    /// "monitorExpireTime" shall be provided" (Table 5.3.2.1.2-1 NOTE 2). `Err` is the
    /// detail and the cause of the 400.
    pub fn of_request(body: &Value, now: u64) -> Result<Self, (&'static str, &'static str)> {
        const INCORRECT: &str = "OPTIONAL_IE_INCORRECT";
        let member = |name: &str| body.get(name).filter(|v| !v.is_null());
        let expires_at = member("monitorExpireTime")
            .map(|time| {
                time.as_str()
                    .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
                    .ok_or(("monitorExpireTime is not a date-time", INCORRECT))
            })
            .transpose()?;
        if expires_at.is_some_and(|at| at <= now) {
            return Err(("monitorExpireTime has passed", INCORRECT));
        }
        let max_reports = member("maximumNumberOfReports")
            .map(|count| match count.as_u64() {
                Some(n) if n > 0 => Ok(u32::try_from(n).unwrap_or(u32::MAX)),
                _ => Err((
                    "maximumNumberOfReports is not a positive integer",
                    INCORRECT,
                )),
            })
            .transpose()?;
        if expires_at.is_none() && max_reports.is_none() {
            return Err((
                "one of maximumNumberOfReports and monitorExpireTime is mandatory",
                "MANDATORY_IE_MISSING",
            ));
        }
        Ok(Self {
            expires_at,
            max_reports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_limits_of_a_request() {
        let now = nextgcore_sbi::datetime::rfc3339_to_epoch("2026-01-01T00:00:00Z").unwrap();
        let of = |body: Value| ReportLimits::of_request(&body, now);
        assert_eq!(
            of(json!({"maximumNumberOfReports": 1})),
            Ok(ReportLimits {
                expires_at: None,
                max_reports: Some(1)
            })
        );
        assert_eq!(
            of(json!({"maximumNumberOfReports": 5_000_000_000u64,
                "monitorExpireTime": "2026-01-01T01:00:01+01:00"})),
            Ok(ReportLimits {
                expires_at: Some(now + 1),
                max_reports: Some(u32::MAX)
            })
        );
        for (body, cause) in [
            (json!({}), "MANDATORY_IE_MISSING"),
            (json!({"monitorExpireTime": null}), "MANDATORY_IE_MISSING"),
            (
                json!({"monitorExpireTime": "2026-01-01T00:00:00Z"}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"monitorExpireTime": "tomorrow"}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"monitorExpireTime": 1_900_000_000}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"maximumNumberOfReports": 0}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"maximumNumberOfReports": -1}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"maximumNumberOfReports": 1.5}),
                "OPTIONAL_IE_INCORRECT",
            ),
            // One good member does not excuse the other.
            (
                json!({"maximumNumberOfReports": 1, "monitorExpireTime": "x"}),
                "OPTIONAL_IE_INCORRECT",
            ),
        ] {
            assert_eq!(of(body.clone()).unwrap_err().1, cause, "{body}");
        }
    }
}
