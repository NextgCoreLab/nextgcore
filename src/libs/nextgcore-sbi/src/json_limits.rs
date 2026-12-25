//! How deep a JSON body may nest, and how large a part of a document is.
//!
//! `serde_json` reads at most 127 levels. The limit for a body leaves room for the
//! documents that an NF puts it into, and no 3GPP data type comes near it.

use serde_json::Value;

use crate::message::SbiHttpMessage;

/// The most levels of objects and arrays that a JSON body, or a patched document, has.
pub const MAX_JSON_DEPTH: usize = 64;

/// The levels of objects and arrays in `value`; 0 for a scalar.
pub fn json_depth(value: &Value) -> usize {
    let deepest = match value {
        Value::Object(members) => members.values().map(json_depth).max(),
        Value::Array(items) => items.iter().map(json_depth).max(),
        _ => return 0,
    };
    1 + deepest.unwrap_or(0)
}

/// The size of `value` as JSON, or `None` when it is over `limit`. Stops there.
pub(crate) fn json_size_within(value: &Value, limit: usize) -> Option<usize> {
    struct Left(usize);
    impl std::io::Write for Left {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(buf.len())
                .ok_or_else(|| std::io::Error::other("over the limit"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut left = Left(limit);
    serde_json::to_writer(&mut left, value).ok()?;
    Some(limit - left.0)
}

/// Whether `text`, if it is JSON, nests deeper than [`MAX_JSON_DEPTH`]. It is not parsed,
/// so this costs one pass and no memory. The content type is not asked, as handlers
/// parse a body whatever it says.
fn nests_too_deeply(text: &[u8]) -> bool {
    if !matches!(text.trim_ascii_start().first(), Some(b'{' | b'[')) {
        return false;
    }
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for byte in text {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Whether the body of a message, or a JSON part of it, nests deeper than
/// [`MAX_JSON_DEPTH`].
pub(crate) fn body_nests_too_deeply(http: &SbiHttpMessage) -> bool {
    let is_json = |content_type: &Option<String>| {
        content_type
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().contains("json"))
    };
    http.content
        .as_ref()
        .is_some_and(|text| nests_too_deeply(text.as_bytes()))
        || http
            .parts
            .iter()
            .any(|part| is_json(&part.content_type) && nests_too_deeply(&part.data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn arrays(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    #[test]
    fn the_depth_of_a_text_is_that_of_its_value() {
        let mixed = |inner: &str| format!(" \n{{\"a\":[1,{{\"b\":{inner}}}],\"c\":[]}}");
        for (text, depth) in [
            ("[]".to_string(), 1),
            (arrays(64), 64),
            (arrays(65), 65),
            (mixed(&arrays(61)), 64),
            (mixed(&arrays(62)), 65),
        ] {
            let value: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(json_depth(&value), depth);
            assert_eq!(nests_too_deeply(text.as_bytes()), depth > MAX_JSON_DEPTH);
        }
        assert_eq!(json_depth(&json!("[[")), 0);
    }

    #[test]
    fn brackets_in_strings_and_side_by_side_do_not_nest() {
        let open = "[{".repeat(100);
        for text in [
            json!({ "a": open, "b": format!("\\\"{open}") }).to_string(),
            json!([format!("\\{open}\""), "\\", open]).to_string(),
            format!("[{}1]", "[],{},".repeat(500)),
            // Not JSON.
            open.replace('[', "x["),
            String::new(),
        ] {
            assert!(!nests_too_deeply(text.as_bytes()), "{text}");
        }
        // After a string with escapes the count goes on.
        let text = format!("{{\"a\\\\\":\"\\\"\",\"b\":{}}}", arrays(64));
        assert!(serde_json::from_str::<Value>(&text).is_ok());
        assert!(nests_too_deeply(text.as_bytes()));
    }

    #[test]
    fn a_size_is_counted_up_to_the_limit() {
        let value = json!({"a": [1, "é"]});
        let size = value.to_string().len();
        assert_eq!(json_size_within(&value, size), Some(size));
        assert_eq!(json_size_within(&value, size - 1), None);
    }
}
