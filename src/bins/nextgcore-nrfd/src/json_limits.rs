//! The limits of an NF profile and of a JSON Patch on it (#2704).
//!
//! TS 29.510 sets none. The values are this NRF's own, far above any profile a real
//! NF registers. They keep one request from using up the memory of the NRF, or its
//! stack: `serde_json` copies, compares, writes and drops a value recursively.

use serde_json::Value;

/// The operations one JSON Patch may have.
pub const MAX_PATCH_OPERATIONS: usize = 256;

/// The levels of objects and arrays an NF profile may have. `serde_json` reads no
/// more than 128, and the state file and a discovery answer put a profile inside
/// further ones.
pub const MAX_PROFILE_DEPTH: usize = 64;

/// The bytes an NF profile may take as JSON, and the bytes the operations of one
/// JSON Patch may add, copy or move in total. It is the size of the largest body
/// the SBI server reads.
pub const MAX_PROFILE_BYTES: usize = nextgcore_sbi::server::DEFAULT_MAX_REQUEST_BODY_SIZE;

/// A document over a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitExceeded {
    /// Over [`MAX_PROFILE_BYTES`].
    Bytes,
    /// Over [`MAX_PROFILE_DEPTH`].
    Depth,
}

impl std::fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes => write!(f, "the NF profile is over {MAX_PROFILE_BYTES} bytes"),
            Self::Depth => write!(f, "the NF profile is over {MAX_PROFILE_DEPTH} levels deep"),
        }
    }
}

/// The bytes `value` takes as compact JSON, counted without building the text.
pub fn json_bytes(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        // Not reachable for a `Value`; if it were, the value could not be stored.
        Err(_) => usize::MAX,
    }
}

/// The levels of objects and arrays in `value`; a scalar has none.
pub fn json_depth(value: &Value) -> usize {
    let deepest = match value {
        Value::Object(members) => members.values().map(json_depth).max(),
        Value::Array(items) => items.iter().map(json_depth).max(),
        _ => return 0,
    };
    1 + deepest.unwrap_or(0)
}

/// The limit a profile that is to be stored exceeds. `held` is the profile it
/// replaces: one restored from before the limits may be over them, and is still
/// updated, for its heartbeats, as long as it does not grow.
pub fn profile_over_limit(profile: &Value, held: Option<&Value>) -> Option<LimitExceeded> {
    let over = |measure: fn(&Value) -> usize, limit| {
        let now = measure(profile);
        now > limit && held.is_none_or(|h| now > measure(h))
    };
    if over(json_depth, MAX_PROFILE_DEPTH) {
        Some(LimitExceeded::Depth)
    } else if over(json_bytes, MAX_PROFILE_BYTES) {
        Some(LimitExceeded::Bytes)
    } else {
        None
    }
}
