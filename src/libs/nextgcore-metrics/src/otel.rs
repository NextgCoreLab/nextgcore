//! What an NF says about OpenTelemetry when it starts (#2932).
//!
//! No exporter is built in: no span, metric or log leaves an NF over OTLP. The metrics
//! are served for Prometheus (see [`crate::nf`]), and the SBI requests carry a W3C
//! `traceparent` (see `nextgcore_sbi::trace_context`).

/// The variable of the OpenTelemetry specification that names a collector.
pub const OTLP_ENDPOINT_VARIABLE: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

/// The start-up line, and whether it is a warning: a collector was named, and nothing
/// is sent to it. The value is left out, as it can hold a credential.
fn start_up_line(endpoint: Option<&std::ffi::OsStr>) -> (log::Level, String) {
    if endpoint.is_some_and(|e| !e.is_empty()) {
        (
            log::Level::Warn,
            format!(
                "OpenTelemetry: {OTLP_ENDPOINT_VARIABLE} has no effect, no exporter is built in"
            ),
        )
    } else {
        (
            log::Level::Info,
            "OpenTelemetry: no exporter is built in".to_string(),
        )
    }
}

/// Log that no OpenTelemetry exporter is built in. An NF calls it once its logger is set.
pub fn log_otel_state() {
    let (level, line) = start_up_line(std::env::var_os(OTLP_ENDPOINT_VARIABLE).as_deref());
    log::log!(level, "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn the_start_up_line_claims_no_exporter_2932() {
        for unset in [None, Some(OsStr::new(""))] {
            let (level, line) = start_up_line(unset);
            assert_eq!(level, log::Level::Info);
            assert!(line.contains("no exporter is built in"), "{line}");
        }
        let (level, line) = start_up_line(Some(OsStr::new("http://user:secret@jaeger:4318")));
        assert_eq!(level, log::Level::Warn);
        assert!(line.contains("OTEL_EXPORTER_OTLP_ENDPOINT has no effect"));
        assert!(!line.contains("secret") && !line.contains("jaeger"));
    }
}
