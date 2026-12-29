//! Logging utilities
//!
//! Exact port of lib/core/nextgcore-log.h and nextgcore-log.c

pub use log::{debug, error, info, trace, warn};

/// Log levels matching C implementation
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum NextgcoreLogLevel {
    None = 0,
    Fatal = 1,
    Error = 2,
    Warn = 3,
    #[default]
    Info = 4,
    Debug = 5,
    Trace = 6,
}

/// Initialize logging
pub fn nextgcore_log_init() {
    env_logger::init();
}

/// The level an NF logs at when `RUST_LOG` is not set: its resolved level
/// ([`nf_log_level`]), case-insensitive (`trace`, `debug`, `info`, `warn`,
/// `error`, `off`). The C configs' `fatal` and `none` (`logger.level`) are
/// `error` and `off`. Anything else is `info`, never a module filter that
/// silences everything.
pub fn nf_default_level(log_level: &str) -> log::LevelFilter {
    let level = log_level.trim();
    if level.eq_ignore_ascii_case("fatal") {
        return log::LevelFilter::Error;
    }
    if level.eq_ignore_ascii_case("none") {
        return log::LevelFilter::Off;
    }
    level
        .parse::<log::LevelFilter>()
        .unwrap_or(log::LevelFilter::Info)
}

/// The level an NF's logger starts at when `RUST_LOG` is unset (#691), the same
/// order for every NF:
///
/// 1. an explicit `--log-level` (`cli`; the flag has no clap default, so an
///    absent flag is `None` and the file can speak);
/// 2. the NF's YAML `logger.level` ([`yaml_logger_level`]);
/// 3. `info`.
///
/// `RUST_LOG`, when set, still replaces the result ([`nf_log_builder`]).
pub fn nf_log_level(cli: Option<&str>, config_path: Option<&str>) -> String {
    cli.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| config_path.and_then(yaml_logger_level))
        .unwrap_or_else(|| "info".to_string())
}

/// `logger.level` from an NF's YAML config, or `None` when the file is missing
/// or unreadable, is not YAML, or has no non-blank `logger.level` string.
/// Silent, because it runs before the logger exists. The NF's own config load
/// reports any problem with the file.
pub fn yaml_logger_level(config_path: &str) -> Option<String> {
    let content = std::fs::read_to_string(config_path).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&content).ok()?;
    doc.get("logger")?
        .get("level")?
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// The logger builder every NF daemon starts from (#691), so they all behave
/// the same:
///
/// - `RUST_LOG`, when set and not blank, is the filter (env_logger syntax,
///   e.g. `info,nextgcore_amfd=debug`), as in `docker/rust/docker-compose.yml`;
/// - otherwise the NF's `--log-level` ([`nf_default_level`]) applies to all
///   targets;
/// - `RUST_LOG_STYLE` sets the colour style; timestamps are in milliseconds.
///
/// An NF with a `--no-color` flag starts its logger with [`nf_log_init`].
pub fn nf_log_builder(log_level: &str) -> env_logger::Builder {
    nf_log_builder_from(
        log_level,
        std::env::var("RUST_LOG").ok().as_deref(),
        std::env::var("RUST_LOG_STYLE").ok().as_deref(),
    )
}

/// Start the logger of an NF that has a `--no-color` flag: [`nf_log_builder`],
/// and with `no_color` no colours, whatever `RUST_LOG_STYLE` says (#3849).
pub fn nf_log_init(log_level: &str, no_color: bool) {
    let rust_log_style = std::env::var("RUST_LOG_STYLE").ok();
    nf_log_builder_from(
        log_level,
        std::env::var("RUST_LOG").ok().as_deref(),
        nf_log_style(no_color, rust_log_style.as_deref()),
    )
    .init();
}

/// The colour style: `--no-color` wins over `RUST_LOG_STYLE`.
fn nf_log_style(no_color: bool, rust_log_style: Option<&str>) -> Option<&str> {
    if no_color {
        Some("never")
    } else {
        rust_log_style
    }
}

/// [`nf_log_builder`] with the environment passed in, so the precedence is
/// testable without touching the process environment.
pub fn nf_log_builder_from(
    log_level: &str,
    rust_log: Option<&str>,
    rust_log_style: Option<&str>,
) -> env_logger::Builder {
    let mut builder = env_logger::Builder::new();
    match rust_log.map(str::trim).filter(|spec| !spec.is_empty()) {
        Some(spec) => builder.parse_filters(spec),
        None => builder.filter_level(nf_default_level(log_level)),
    };
    if let Some(style) = rust_log_style {
        builder.parse_write_style(style);
    }
    builder.format_timestamp_millis();
    builder
}

/// Logging macros matching C implementation
#[macro_export]
macro_rules! nextgcore_fatal {
    ($($arg:tt)*) => {
        log::error!("[FATAL] {}", format!($($arg)*));
        std::process::abort();
    };
}

#[macro_export]
macro_rules! nextgcore_error {
    ($($arg:tt)*) => {
        log::error!($($arg)*);
    };
}

#[macro_export]
macro_rules! nextgcore_warn {
    ($($arg:tt)*) => {
        log::warn!($($arg)*);
    };
}

#[macro_export]
macro_rules! nextgcore_info {
    ($($arg:tt)*) => {
        log::info!($($arg)*);
    };
}

#[macro_export]
macro_rules! nextgcore_debug {
    ($($arg:tt)*) => {
        log::debug!($($arg)*);
    };
}

#[macro_export]
macro_rules! nextgcore_trace {
    ($($arg:tt)*) => {
        log::trace!($($arg)*);
    };
}

/// Assertion macro matching C implementation
#[macro_export]
macro_rules! nextgcore_assert {
    ($cond:expr) => {
        if !$cond {
            log::error!("Assertion failed: {}", stringify!($cond));
            std::process::abort();
        }
    };
}

/// Expectation macro (non-fatal assertion)
#[macro_export]
macro_rules! nextgcore_expect {
    ($cond:expr) => {
        if !$cond {
            log::error!("Expectation failed: {}", stringify!($cond));
        }
    };
}

//
// B2.3: OpenTelemetry-Compatible Structured Logging (6G Feature)
//

use std::collections::HashMap;
use std::fmt;

/// Log severity level matching OpenTelemetry specification
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OtelSeverity {
    Trace = 1,
    Trace2 = 2,
    Trace3 = 3,
    Trace4 = 4,
    Debug = 5,
    Debug2 = 6,
    Debug3 = 7,
    Debug4 = 8,
    Info = 9,
    Info2 = 10,
    Info3 = 11,
    Info4 = 12,
    Warn = 13,
    Warn2 = 14,
    Warn3 = 15,
    Warn4 = 16,
    Error = 17,
    Error2 = 18,
    Error3 = 19,
    Error4 = 20,
    Fatal = 21,
    Fatal2 = 22,
    Fatal3 = 23,
    Fatal4 = 24,
}

impl OtelSeverity {
    /// Get severity text
    pub fn to_text(&self) -> &'static str {
        match self {
            OtelSeverity::Trace
            | OtelSeverity::Trace2
            | OtelSeverity::Trace3
            | OtelSeverity::Trace4 => "TRACE",
            OtelSeverity::Debug
            | OtelSeverity::Debug2
            | OtelSeverity::Debug3
            | OtelSeverity::Debug4 => "DEBUG",
            OtelSeverity::Info
            | OtelSeverity::Info2
            | OtelSeverity::Info3
            | OtelSeverity::Info4 => "INFO",
            OtelSeverity::Warn
            | OtelSeverity::Warn2
            | OtelSeverity::Warn3
            | OtelSeverity::Warn4 => "WARN",
            OtelSeverity::Error
            | OtelSeverity::Error2
            | OtelSeverity::Error3
            | OtelSeverity::Error4 => "ERROR",
            OtelSeverity::Fatal
            | OtelSeverity::Fatal2
            | OtelSeverity::Fatal3
            | OtelSeverity::Fatal4 => "FATAL",
        }
    }
}

/// Attribute value types for structured logging
#[derive(Debug, Clone)]
pub enum AttributeValue {
    String(String),
    Int(i64),
    Double(f64),
    Bool(bool),
    Bytes(Vec<u8>),
}

impl fmt::Display for AttributeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttributeValue::String(s) => write!(f, "{s}"),
            AttributeValue::Int(i) => write!(f, "{i}"),
            AttributeValue::Double(d) => write!(f, "{d}"),
            AttributeValue::Bool(b) => write!(f, "{b}"),
            AttributeValue::Bytes(b) => write!(f, "{b:?}"),
        }
    }
}

/// OpenTelemetry-compatible structured log record
#[derive(Debug, Clone)]
pub struct OtelLogRecord {
    /// Timestamp (nanoseconds since epoch)
    pub timestamp: u128,
    /// Observed timestamp (nanoseconds since epoch)
    pub observed_timestamp: u128,
    /// Severity number
    pub severity_number: OtelSeverity,
    /// Severity text
    pub severity_text: String,
    /// Log body/message
    pub body: String,
    /// Resource attributes (e.g., service.name, service.instance.id)
    pub resource_attributes: HashMap<String, AttributeValue>,
    /// Log attributes (custom fields)
    pub attributes: HashMap<String, AttributeValue>,
    /// Trace context (trace_id, span_id)
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub trace_flags: u8,
}

impl OtelLogRecord {
    /// Create a new log record
    pub fn new(severity: OtelSeverity, message: impl Into<String>) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_nanos();

        OtelLogRecord {
            timestamp: now,
            observed_timestamp: now,
            severity_number: severity,
            severity_text: severity.to_text().to_string(),
            body: message.into(),
            resource_attributes: HashMap::new(),
            attributes: HashMap::new(),
            trace_id: None,
            span_id: None,
            trace_flags: 0,
        }
    }

    /// Add a resource attribute
    pub fn with_resource_attr(mut self, key: impl Into<String>, value: AttributeValue) -> Self {
        self.resource_attributes.insert(key.into(), value);
        self
    }

    /// Add a log attribute
    pub fn with_attr(mut self, key: impl Into<String>, value: AttributeValue) -> Self {
        self.attributes.insert(key.into(), value);
        self
    }

    /// Set trace context
    pub fn with_trace_context(mut self, trace_id: String, span_id: String, flags: u8) -> Self {
        self.trace_id = Some(trace_id);
        self.span_id = Some(span_id);
        self.trace_flags = flags;
        self
    }

    /// Format as JSON (compatible with OTLP)
    pub fn to_json(&self) -> String {
        // Simple JSON formatting (in production, use serde_json)
        let mut json = format!(
            r#"{{"timestamp":{},"observedTimestamp":{},"severityNumber":{},"severityText":"{}","body":"{}""#,
            self.timestamp,
            self.observed_timestamp,
            self.severity_number as i32,
            self.severity_text,
            self.body.replace("\"", "\\\"")
        );

        if !self.resource_attributes.is_empty() {
            json.push_str(r#","resourceAttributes":{"#);
            let attrs: Vec<String> = self
                .resource_attributes
                .iter()
                .map(|(k, v)| format!(r#""{k}":"{v}""#))
                .collect();
            json.push_str(&attrs.join(","));
            json.push('}');
        }

        if !self.attributes.is_empty() {
            json.push_str(r#","attributes":{"#);
            let attrs: Vec<String> = self
                .attributes
                .iter()
                .map(|(k, v)| format!(r#""{k}":"{v}""#))
                .collect();
            json.push_str(&attrs.join(","));
            json.push('}');
        }

        if let (Some(trace_id), Some(span_id)) = (&self.trace_id, &self.span_id) {
            json.push_str(&format!(
                r#","traceId":"{}","spanId":"{}","traceFlags":{}"#,
                trace_id, span_id, self.trace_flags
            ));
        }

        json.push('}');
        json
    }

    /// Emit the log record
    pub fn emit(&self) {
        // For now, emit as structured log line
        let level_str = self.severity_text.as_str();
        let msg = format!(
            "[{}] {} (trace_id={}, span_id={}) {}",
            level_str,
            self.body,
            self.trace_id.as_deref().unwrap_or("none"),
            self.span_id.as_deref().unwrap_or("none"),
            self.attributes
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
        );

        match self.severity_number {
            OtelSeverity::Trace
            | OtelSeverity::Trace2
            | OtelSeverity::Trace3
            | OtelSeverity::Trace4 => {
                log::trace!("{msg}");
            }
            OtelSeverity::Debug
            | OtelSeverity::Debug2
            | OtelSeverity::Debug3
            | OtelSeverity::Debug4 => {
                log::debug!("{msg}");
            }
            OtelSeverity::Info
            | OtelSeverity::Info2
            | OtelSeverity::Info3
            | OtelSeverity::Info4 => {
                log::info!("{msg}");
            }
            OtelSeverity::Warn
            | OtelSeverity::Warn2
            | OtelSeverity::Warn3
            | OtelSeverity::Warn4 => {
                log::warn!("{msg}");
            }
            OtelSeverity::Error
            | OtelSeverity::Error2
            | OtelSeverity::Error3
            | OtelSeverity::Error4 => {
                log::error!("{msg}");
            }
            OtelSeverity::Fatal
            | OtelSeverity::Fatal2
            | OtelSeverity::Fatal3
            | OtelSeverity::Fatal4 => {
                log::error!("[FATAL] {msg}");
            }
        }
    }
}

/// Structured logging macros with OpenTelemetry compatibility
#[macro_export]
macro_rules! otel_log {
    ($severity:expr, $msg:expr, $($key:expr => $value:expr),*) => {{
        let mut record = $crate::log::OtelLogRecord::new($severity, $msg);
        $(
            record = record.with_attr($key, $value);
        )*
        record.emit();
    }};
}

#[macro_export]
macro_rules! otel_info {
    ($msg:expr $(, $key:expr => $value:expr)*) => {
        otel_log!($crate::log::OtelSeverity::Info, $msg $(, $key => $value)*)
    };
}

#[macro_export]
macro_rules! otel_warn {
    ($msg:expr $(, $key:expr => $value:expr)*) => {
        otel_log!($crate::log::OtelSeverity::Warn, $msg $(, $key => $value)*)
    };
}

#[macro_export]
macro_rules! otel_error {
    ($msg:expr $(, $key:expr => $value:expr)*) => {
        otel_log!($crate::log::OtelSeverity::Error, $msg $(, $key => $value)*)
    };
}

#[cfg(test)]
mod otel_tests {
    use super::*;

    #[test]
    fn test_otel_severity_text() {
        assert_eq!(OtelSeverity::Trace.to_text(), "TRACE");
        assert_eq!(OtelSeverity::Debug.to_text(), "DEBUG");
        assert_eq!(OtelSeverity::Info.to_text(), "INFO");
        assert_eq!(OtelSeverity::Warn.to_text(), "WARN");
        assert_eq!(OtelSeverity::Error.to_text(), "ERROR");
        assert_eq!(OtelSeverity::Fatal.to_text(), "FATAL");
    }

    #[test]
    fn test_otel_log_record_creation() {
        let record = OtelLogRecord::new(OtelSeverity::Info, "Test message");
        assert_eq!(record.body, "Test message");
        assert_eq!(record.severity_text, "INFO");
        assert_eq!(record.severity_number, OtelSeverity::Info);
    }

    #[test]
    fn test_otel_log_record_with_attributes() {
        let record = OtelLogRecord::new(OtelSeverity::Info, "Test")
            .with_attr("user_id", AttributeValue::String("user123".to_string()))
            .with_attr("session_id", AttributeValue::Int(42))
            .with_attr("active", AttributeValue::Bool(true));

        assert_eq!(record.attributes.len(), 3);
        assert!(record.attributes.contains_key("user_id"));
        assert!(record.attributes.contains_key("session_id"));
        assert!(record.attributes.contains_key("active"));
    }

    #[test]
    fn test_otel_log_record_with_trace_context() {
        let record = OtelLogRecord::new(OtelSeverity::Debug, "Traced log").with_trace_context(
            "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            "00f067aa0ba902b7".to_string(),
            1,
        );

        assert_eq!(
            record.trace_id,
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string())
        );
        assert_eq!(record.span_id, Some("00f067aa0ba902b7".to_string()));
        assert_eq!(record.trace_flags, 1);
    }

    #[test]
    fn test_otel_log_record_json() {
        let record = OtelLogRecord::new(OtelSeverity::Info, "Test JSON")
            .with_attr("key", AttributeValue::String("value".to_string()));

        let json = record.to_json();
        assert!(json.contains("\"body\":\"Test JSON\""));
        assert!(json.contains("\"severityText\":\"INFO\""));
        assert!(json.contains("\"key\":\"value\""));
    }
}

#[cfg(test)]
mod nf_log_builder_tests {
    use super::*;
    use log::{Level, Log, Metadata};

    fn enabled(logger: &env_logger::Logger, target: &str, level: Level) -> bool {
        logger.enabled(&Metadata::builder().target(target).level(level).build())
    }

    #[test]
    fn log_level_applies_when_rust_log_is_unset_or_blank() {
        for rust_log in [None, Some(""), Some("  ")] {
            let logger = nf_log_builder_from("debug", rust_log, None).build();
            assert!(
                enabled(&logger, "nextgcore_amfd", Level::Debug),
                "{rust_log:?}"
            );
            assert!(
                !enabled(&logger, "nextgcore_amfd", Level::Trace),
                "{rust_log:?}"
            );
        }
    }

    /// #3849: `--no-color` wins over `RUST_LOG_STYLE`, and without it the
    /// variable decides.
    #[test]
    fn no_color_wins_over_rust_log_style_3849() {
        for style in [None, Some("auto"), Some("always"), Some("never")] {
            assert_eq!(nf_log_style(true, style), Some("never"));
            assert_eq!(nf_log_style(false, style), style);
        }
    }

    #[test]
    fn rust_log_overrides_log_level_per_target() {
        // docker/rust/docker-compose.yml's amf filter (#691).
        let logger = nf_log_builder_from("warn", Some("info,nextgcore_amfd=debug"), None).build();
        assert!(enabled(&logger, "nextgcore_amfd::ngap", Level::Debug));
        assert!(!enabled(&logger, "nextgcore_amfd", Level::Trace));
        assert!(enabled(&logger, "nextgcore_sbi", Level::Info));
        assert!(!enabled(&logger, "nextgcore_sbi", Level::Debug));

        let logger = nf_log_builder_from("trace", Some("error"), None).build();
        assert!(!enabled(&logger, "nextgcore_amfd", Level::Warn));
    }

    #[test]
    fn log_level_is_case_insensitive_and_unknown_is_info() {
        assert_eq!(nf_default_level("DEBUG"), log::LevelFilter::Debug);
        assert_eq!(nf_default_level(" Warn "), log::LevelFilter::Warn);
        assert_eq!(nf_default_level("off"), log::LevelFilter::Off);
        assert_eq!(nf_default_level("verbose"), log::LevelFilter::Info);
        assert_eq!(nf_default_level(""), log::LevelFilter::Info);

        let logger = nf_log_builder_from("verbose", None, None).build();
        assert!(enabled(&logger, "nextgcore_upfd", Level::Info));
        assert!(!enabled(&logger, "nextgcore_upfd", Level::Debug));
    }

    /// The C configs' level names (`logger.level`) map onto the nearest filter.
    #[test]
    fn c_config_level_names_map_to_filters() {
        assert_eq!(nf_default_level("fatal"), log::LevelFilter::Error);
        assert_eq!(nf_default_level("NONE"), log::LevelFilter::Off);
    }

    /// #691 follow-up: `--log-level`, then the file's `logger.level`, then
    /// `info`, for every NF.
    #[test]
    fn the_level_is_the_flag_then_the_file_then_info() {
        let dir = std::env::temp_dir().join(format!("nextgcore-loglevel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p.to_string_lossy().into_owned()
        };
        let debug = file(
            "debug.yaml",
            "logger:\n  file:\n    path: /x.log\n  level: debug\nnf: {}\n",
        );
        let flow = file("flow.yaml", "logger: { level: trace }\n");
        let blank = file("blank.yaml", "logger:\n  level: \"  \"\n");
        let none = file("none.yaml", "amf:\n  sbi: {}\n");
        let broken = file("broken.yaml", "logger: [unclosed\n");
        let missing = dir.join("missing.yaml").to_string_lossy().into_owned();

        assert_eq!(
            nf_log_level(Some("warn"), Some(&debug)),
            "warn",
            "the flag wins"
        );
        assert_eq!(nf_log_level(None, Some(&debug)), "debug", "then the file");
        assert_eq!(
            nf_log_level(Some("  "), Some(&debug)),
            "debug",
            "a blank flag is no flag"
        );
        assert_eq!(nf_log_level(None, Some(&flow)), "trace");
        for path in [&blank, &none, &broken, &missing] {
            assert_eq!(nf_log_level(None, Some(path)), "info", "{path}");
        }
        assert_eq!(nf_log_level(None, None), "info");

        // RUST_LOG still replaces whatever this resolved to.
        let logger =
            nf_log_builder_from(&nf_log_level(None, Some(&debug)), Some("error"), None).build();
        assert!(!enabled(&logger, "nextgcore_amfd", Level::Warn));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
