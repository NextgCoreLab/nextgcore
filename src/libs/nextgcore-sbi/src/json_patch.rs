//! Minimal RFC 6902 JSON Patch engine.
//!
//! Several 3GPP PATCH operations carry a `PatchDocument` — an array of RFC 6902
//! `PatchItem`s under content type `application/json-patch+json` — and NOT an
//! RFC 7396 merge-patch: TS 29.531 Nnssf_NSSAIAvailability and TS 29.536
//! Nnsacf_SliceEventExposure `PartialModifySubscription` are two. This module
//! applies such documents to a `serde_json::Value` with full
//! add/remove/replace/test/copy/move support and RFC 6901 pointer semantics
//! (`~0`/`~1` unescaping, `-` array append).
//!
//! Moved here from `nextgcore-nssfd` when nsacfd needed the same engine (#96):
//! a second hand-rolled RFC 6902 implementation is two places for one pointer- or
//! escaping bug to live.

use serde_json::Value;

use crate::json_limits::{json_depth, json_size_within, MAX_JSON_DEPTH};

/// The most bytes of JSON that the `copy` and `move` operations of one patch may carry
/// together.
pub const MAX_COPIED_BYTES: usize = 1 << 20;

/// The most operations of one patch.
pub const MAX_OPERATIONS: usize = 1024;

/// Refuse a patch of more than [`MAX_OPERATIONS`], before any of them is applied.
pub fn check_operation_count(ops: &[Value]) -> Result<(), String> {
    if ops.len() > MAX_OPERATIONS {
        return Err(format!(
            "the patch has more than {MAX_OPERATIONS} operations"
        ));
    }
    Ok(())
}

/// What the operations of one patch may still copy or move.
#[derive(Debug)]
pub struct CopyBudget(usize);

impl Default for CopyBudget {
    fn default() -> Self {
        Self(MAX_COPIED_BYTES)
    }
}

impl CopyBudget {
    /// Take the size of `value`. Once it is not enough nothing is left, so the work for
    /// the operations after that is bounded too.
    fn take(&mut self, value: &Value) -> Result<(), String> {
        let size = json_size_within(value, self.0);
        self.0 = size.map_or(0, |size| self.0 - size);
        size.map(|_| ())
            .ok_or_else(|| "the patch copies too much data".to_string())
    }
}

/// Apply an RFC 6902 patch document (JSON array of operations) to `doc`, within
/// [`MAX_OPERATIONS`], [`MAX_COPIED_BYTES`] and [`MAX_JSON_DEPTH`].
///
/// On error the operations before the failed one are applied; callers should apply to
/// a clone and only commit on success.
pub fn apply_patch(doc: &mut Value, patch: &Value) -> Result<(), String> {
    let ops = patch
        .as_array()
        .ok_or_else(|| "patch document must be a JSON array".to_string())?;
    if ops.is_empty() {
        return Err("patch document must contain at least one operation".to_string());
    }
    check_operation_count(ops)?;
    let mut budget = CopyBudget::default();
    for (i, op) in ops.iter().enumerate() {
        apply_operation(doc, op, &mut budget).map_err(|e| format!("op[{i}]: {e}"))?;
    }
    Ok(())
}

/// Apply one operation of a patch, all of whose operations share `budget`; the caller
/// has seen to [`check_operation_count`]. On error `doc` is as it was.
pub fn apply_operation(doc: &mut Value, op: &Value, budget: &mut CopyBudget) -> Result<(), String> {
    let op_name = op
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'op'".to_string())?;
    let path = op
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'path'".to_string())?;
    let tokens = split_pointer(path)?;

    match op_name {
        "add" => {
            let value = op.get("value").ok_or("'add' requires 'value'")?;
            check_depth(&tokens, value)?;
            add_value(doc, &tokens, value.clone()).map_err(|(e, _)| e)
        }
        "replace" => {
            let value = op.get("value").ok_or("'replace' requires 'value'")?;
            check_depth(&tokens, value)?;
            if get_value(doc, &tokens).is_none() {
                return Err(format!("'replace' target does not exist: {path}"));
            }
            remove_value(doc, &tokens)?;
            add_value(doc, &tokens, value.clone()).map_err(|(e, _)| e)
        }
        "remove" => remove_value(doc, &tokens).map(|_| ()),
        "test" => {
            let expected = op.get("value").ok_or("'test' requires 'value'")?;
            let actual = get_value(doc, &tokens)
                .ok_or_else(|| format!("'test' target does not exist: {path}"))?;
            if actual == expected {
                Ok(())
            } else {
                Err(format!("'test' failed at {path}"))
            }
        }
        "copy" | "move" => {
            let from = op
                .get("from")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("'{op_name}' requires 'from'"))?;
            let from_tokens = split_pointer(from)?;
            let source = get_value(doc, &from_tokens)
                .ok_or_else(|| format!("'{op_name}' source does not exist: {from}"))?;
            budget.take(source)?;
            check_depth(&tokens, source)?;
            if op_name == "copy" {
                let value = source.clone();
                return add_value(doc, &tokens, value).map_err(|(e, _)| e);
            }
            let value = remove_value(doc, &from_tokens)?;
            add_value(doc, &tokens, value).map_err(|(e, value)| {
                // Back to where it was, which is still there.
                match add_value(doc, &from_tokens, value) {
                    Ok(()) => e,
                    Err((undo, _)) => format!("{e}; and not taken back: {undo}"),
                }
            })
        }
        other => Err(format!("unsupported op '{other}'")),
    }
}

/// Refuse a `value` that would end below [`MAX_JSON_DEPTH`] when written at `tokens`.
fn check_depth(tokens: &[String], value: &Value) -> Result<(), String> {
    if tokens.len() + json_depth(value) > MAX_JSON_DEPTH {
        return Err("the patch nests too deeply".to_string());
    }
    Ok(())
}

/// Split an RFC 6901 JSON pointer into unescaped reference tokens.
fn split_pointer(pointer: &str) -> Result<Vec<String>, String> {
    if pointer.is_empty() {
        return Err("whole-document pointer \"\" is not supported here".to_string());
    }
    if !pointer.starts_with('/') {
        return Err(format!("invalid JSON pointer: {pointer}"));
    }
    Ok(pointer[1..]
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect())
}

fn get_value<'a>(doc: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    let mut current = doc;
    for token in tokens {
        current = match current {
            Value::Object(map) => map.get(token)?,
            Value::Array(arr) => arr.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn get_parent_mut<'a>(doc: &'a mut Value, tokens: &[String]) -> Result<&'a mut Value, String> {
    let mut current = doc;
    for token in &tokens[..tokens.len() - 1] {
        current = match current {
            Value::Object(map) => map
                .get_mut(token)
                .ok_or_else(|| format!("path segment not found: {token}"))?,
            Value::Array(arr) => {
                let idx = token
                    .parse::<usize>()
                    .map_err(|_| format!("invalid array index: {token}"))?;
                arr.get_mut(idx)
                    .ok_or_else(|| format!("array index out of bounds: {idx}"))?
            }
            _ => return Err(format!("cannot traverse into scalar at: {token}")),
        };
    }
    Ok(current)
}

/// `Err` gives the value back.
fn add_value(doc: &mut Value, tokens: &[String], value: Value) -> Result<(), (String, Value)> {
    let last = tokens.last().expect("tokens non-empty").clone();
    let parent = match get_parent_mut(doc, tokens) {
        Ok(parent) => parent,
        Err(e) => return Err((e, value)),
    };
    match parent {
        Value::Object(map) => {
            map.insert(last, value);
            Ok(())
        }
        Value::Array(arr) if last == "-" => {
            arr.push(value);
            Ok(())
        }
        Value::Array(arr) => match last.parse::<usize>() {
            Err(_) => Err((format!("invalid array index: {last}"), value)),
            Ok(idx) if idx > arr.len() => Err((format!("array index out of bounds: {idx}"), value)),
            Ok(idx) => {
                arr.insert(idx, value);
                Ok(())
            }
        },
        _ => Err(("cannot add into a scalar value".to_string(), value)),
    }
}

fn remove_value(doc: &mut Value, tokens: &[String]) -> Result<Value, String> {
    let last = tokens.last().expect("tokens non-empty").clone();
    let parent = get_parent_mut(doc, tokens)?;
    match parent {
        Value::Object(map) => map
            .remove(&last)
            .ok_or_else(|| format!("member not found: {last}")),
        Value::Array(arr) => {
            let idx = last
                .parse::<usize>()
                .map_err(|_| format!("invalid array index: {last}"))?;
            if idx >= arr.len() {
                return Err(format!("array index out of bounds: {idx}"));
            }
            Ok(arr.remove(idx))
        }
        _ => Err("cannot remove from a scalar value".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_add_object_member() {
        let mut doc = json!({"a": 1});
        apply_patch(&mut doc, &json!([{"op": "add", "path": "/b", "value": 2}])).unwrap();
        assert_eq!(doc, json!({"a": 1, "b": 2}));
    }

    #[test]
    fn test_add_array_append_and_insert() {
        let mut doc = json!({"list": [1, 3]});
        apply_patch(
            &mut doc,
            &json!([
                {"op": "add", "path": "/list/1", "value": 2},
                {"op": "add", "path": "/list/-", "value": 4}
            ]),
        )
        .unwrap();
        assert_eq!(doc, json!({"list": [1, 2, 3, 4]}));
    }

    #[test]
    fn test_replace_and_remove() {
        let mut doc = json!({"a": {"b": 1}, "c": [10, 20]});
        apply_patch(
            &mut doc,
            &json!([
                {"op": "replace", "path": "/a/b", "value": 5},
                {"op": "remove", "path": "/c/0"}
            ]),
        )
        .unwrap();
        assert_eq!(doc, json!({"a": {"b": 5}, "c": [20]}));
    }

    #[test]
    fn test_replace_missing_target_fails() {
        let mut doc = json!({"a": 1});
        let err = apply_patch(
            &mut doc,
            &json!([{"op": "replace", "path": "/missing", "value": 1}]),
        )
        .unwrap_err();
        assert!(err.contains("does not exist"));
    }

    #[test]
    fn test_test_op() {
        let mut doc = json!({"a": 1});
        assert!(apply_patch(&mut doc, &json!([{"op": "test", "path": "/a", "value": 1}])).is_ok());
        assert!(apply_patch(&mut doc, &json!([{"op": "test", "path": "/a", "value": 2}])).is_err());
    }

    #[test]
    fn test_move_and_copy() {
        let mut doc = json!({"a": 1, "b": {}});
        apply_patch(
            &mut doc,
            &json!([
                {"op": "copy", "from": "/a", "path": "/b/copied"},
                {"op": "move", "from": "/a", "path": "/b/moved"}
            ]),
        )
        .unwrap();
        assert_eq!(doc, json!({"b": {"copied": 1, "moved": 1}}));
    }

    #[test]
    fn test_pointer_unescaping() {
        let mut doc = json!({"a/b": {"x~y": 1}});
        assert!(apply_patch(
            &mut doc,
            &json!([{"op": "test", "path": "/a~1b/x~0y", "value": 1}])
        )
        .is_ok());
    }

    #[test]
    fn test_invalid_documents() {
        let mut doc = json!({});
        assert!(apply_patch(&mut doc, &json!({})).is_err());
        assert!(apply_patch(&mut doc, &json!([])).is_err());
        assert!(apply_patch(&mut doc, &json!([{"op": "bogus", "path": "/a"}])).is_err());
        assert!(apply_patch(&mut doc, &json!([{"op": "add", "value": 1}])).is_err());
        assert!(apply_patch(
            &mut doc,
            &json!([{"op": "add", "path": "no-slash", "value": 1}])
        )
        .is_err());
    }

    #[test]
    fn a_patch_has_at_most_1024_operations() {
        let add = json!({"op": "add", "path": "/list/-", "value": 1});
        for (count, fits) in [(MAX_OPERATIONS, true), (MAX_OPERATIONS + 1, false)] {
            let mut doc = json!({"list": []});
            let result = apply_patch(&mut doc, &Value::Array(vec![add.clone(); count]));
            assert_eq!(result.is_ok(), fits, "{result:?}");
            let applied = doc["list"].as_array().map(Vec::len);
            assert_eq!(applied, Some(if fits { count } else { 0 }));
        }
    }

    #[test]
    fn a_patch_copies_a_limited_size() {
        let mut doc = json!({"a": ["x".repeat(1000)]});
        let double = json!({"op": "copy", "from": "/a", "path": "/a/-"});
        assert!(apply_patch(&mut doc.clone(), &json!([double, double])).is_ok());
        let refused = apply_patch(&mut doc, &Value::Array(vec![double; 14]));
        let size = doc.to_string().len();
        assert!(refused.is_err(), "the document has {size} bytes");
        assert!(size <= 3 * (1 << 20), "{size}");
    }

    /// What is written ends at level 64 at most, whichever operation writes it.
    #[test]
    fn a_patch_does_not_nest_a_document_too_deeply() {
        let nested = |levels: usize| (0..levels).fold(json!(1), |v, _| json!([v]));
        let deep_path = "/deep".to_string() + &"/0".repeat(39);
        let doc = json!({"a": {"b": 1}, "deep": nested(40), "flat": nested(24)});
        for (op, fits) in [
            (
                json!({"op": "add", "path": "/a/c", "value": nested(62)}),
                true,
            ),
            (
                json!({"op": "add", "path": "/a/c", "value": nested(63)}),
                false,
            ),
            (
                json!({"op": "replace", "path": "/a/b", "value": nested(62)}),
                true,
            ),
            (
                json!({"op": "replace", "path": "/a/b", "value": nested(63)}),
                false,
            ),
            (
                json!({"op": "copy", "from": "/flat", "path": deep_path}),
                true,
            ),
            (
                json!({"op": "copy", "from": "/deep", "path": deep_path}),
                false,
            ),
            (
                json!({"op": "move", "from": "/flat", "path": deep_path}),
                true,
            ),
        ] {
            let mut patched = doc.clone();
            let result = apply_patch(&mut patched, &json!([op]));
            assert_eq!(result.is_ok(), fits, "{op} {result:?}");
            assert!(json_depth(&patched) <= MAX_JSON_DEPTH);
            if !fits {
                assert_eq!(patched, doc);
            }
        }
    }

    /// A move whose target is not there leaves the source where it was.
    #[test]
    fn a_failed_move_changes_nothing() {
        let before = json!({"list": [1, 2, 3], "s": "x", "o": {"p": {}}});
        for (from, path) in [
            ("/list/1", "/absent/x"),
            ("/list/0", "/list/7"),
            ("/list/0", "/list/x"),
            ("/s", "/s/y"),
            ("/o", "/o/p/q"),
        ] {
            let mut doc = before.clone();
            let op = json!([{"op": "move", "from": from, "path": path}]);
            assert!(apply_patch(&mut doc, &op).is_err(), "{op}");
            assert_eq!(doc, before, "{op}");
        }
    }

    /// Once a patch has copied too much, it copies nothing more.
    #[test]
    fn a_spent_budget_stays_spent() {
        let mut doc = json!({"big": "x".repeat(MAX_COPIED_BYTES), "small": 1});
        let mut budget = CopyBudget::default();
        let copy = |from: &str| json!({"op": "copy", "from": from, "path": "/n"});
        assert!(apply_operation(&mut doc, &copy("/small"), &mut budget).is_ok());
        for from in ["/big", "/small"] {
            let refused = apply_operation(&mut doc, &copy(from), &mut budget);
            assert!(refused.unwrap_err().contains("too much"));
        }
        assert_eq!(doc["n"], 1);
    }
}
