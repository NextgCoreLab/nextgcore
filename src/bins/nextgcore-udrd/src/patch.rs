//! The one way this UDR applies a PATCH body to a stored document (#2971, #2972).
//!
//! A body is a `PatchItem` array (RFC 6902, `application/json-patch+json`) or a merge
//! document (RFC 7396). A JSON Patch is applied completely or not at all. Only a
//! consumer that negotiated `PatchReport` (TS 29.504 table 6.1.8-1) gets the
//! instructions that can be carried out applied and the others reported back
//! (TS 29.505, NOTE 2 of the PATCH response tables).

use crate::data_store::merge_patch;
use nextgcore_sbi::json_patch;
use serde_json::{json, Value};

/// `PatchReport`, TS 29.504 table 6.1.8-1.
const PATCH_REPORT_FEATURE: u32 = 7;

/// The most bytes of JSON the `copy` and `move` instructions of one patch may carry
/// together. A document can grow by its own size with each `copy`.
const MAX_COPIED_BYTES: usize = 1 << 20;

/// The deepest level a patch may write at.
const MAX_DEPTH: usize = 64;

/// A patched document, not stored yet.
#[derive(Debug, PartialEq)]
pub struct Patched {
    pub doc: Value,
    /// The `ReportItem`s (TS 29.571) of the discarded instructions; empty unless the
    /// consumer negotiated `PatchReport`.
    pub discarded: Vec<Value>,
}

/// Whether `supported_features`, the query parameter of the request, has `PatchReport`.
pub fn wants_report(supported_features: Option<&str>) -> bool {
    supported_features
        .is_some_and(|f| nextgcore_sbi::service_list::has_feature(f, PATCH_REPORT_FEATURE))
}

/// `stored` with `patch` applied; `Err` says why the patch is refused as a whole.
pub fn apply(stored: &Value, patch: &Value, report: bool) -> Result<Patched, String> {
    let mut doc = stored.clone();
    let items = match patch {
        Value::Object(_) => {
            check_depth(0, patch)?;
            merge_patch(&mut doc, patch);
            return Ok(Patched {
                doc,
                discarded: Vec::new(),
            });
        }
        Value::Array(items) if !items.is_empty() => items,
        Value::Array(_) => return Err("the PatchItem array is empty".to_string()),
        _ => return Err("the body is neither a PatchItem array nor an object".to_string()),
    };
    for (index, item) in items.iter().enumerate() {
        check_item(item).map_err(|e| failed(index, &e))?;
    }
    let mut discarded = Vec::new();
    let mut copied = 0;
    for (index, item) in items.iter().enumerate() {
        let Err(reason) = apply_item(&mut doc, item, &mut copied) else {
            continue;
        };
        // A `test` is the condition under which the consumer wants the others.
        if !report || item["op"] == "test" {
            return Err(failed(index, &reason));
        }
        discarded.push(json!({ "path": item["path"], "reason": failed(index, &reason) }));
    }
    if discarded.len() == items.len() {
        return Err("no instruction can be applied".to_string());
    }
    Ok(Patched { doc, discarded })
}

/// TS 29.571 `ReportItem.reason`: names the operation by its array index.
fn failed(index: usize, reason: &str) -> String {
    format!("{reason} (failed operation index= {index})")
}

/// Whether `item` is a `PatchItem` at all (TS 29.571): no report can be made of one
/// that is not.
fn check_item(item: &Value) -> Result<(), String> {
    let pointer = |member: &str| match item.get(member).and_then(Value::as_str) {
        Some(p) if p.is_empty() || p.starts_with('/') => Ok(()),
        Some(_) => Err(format!("{member} is not a JSON pointer")),
        None => Err(format!("{member} is missing")),
    };
    pointer("path")?;
    match item.get("op").and_then(Value::as_str) {
        Some("remove") => Ok(()),
        Some("add" | "replace" | "test") if item.get("value").is_some() => Ok(()),
        Some("add" | "replace" | "test") => Err("value is missing".to_string()),
        Some("copy" | "move") => pointer("from"),
        Some(_) => Err("unsupported op".to_string()),
        None => Err("op is missing".to_string()),
    }
}

/// Refuse a `value` that would end below [`MAX_DEPTH`] when written at `level`.
fn check_depth(level: usize, value: &Value) -> Result<(), String> {
    if level > MAX_DEPTH {
        return Err("the patch nests too deeply".to_string());
    }
    match value {
        Value::Object(map) => map.values().try_for_each(|v| check_depth(level + 1, v)),
        Value::Array(list) => list.iter().try_for_each(|v| check_depth(level + 1, v)),
        _ => Ok(()),
    }
}

/// Apply one instruction. On `Err`, `doc` is as it was.
fn apply_item(doc: &mut Value, item: &Value, copied: &mut usize) -> Result<(), String> {
    let level = item["path"]
        .as_str()
        .unwrap_or_default()
        .matches('/')
        .count();
    check_depth(level, &item["value"])?;
    let mut moved = None;
    if let Some("copy" | "move") = item["op"].as_str() {
        let from = item["from"].as_str().unwrap_or_default();
        let source = doc
            .pointer(from)
            .filter(|_| !from.is_empty())
            .ok_or("the source does not exist")?;
        *copied = copied.saturating_add(source.to_string().len());
        if *copied > MAX_COPIED_BYTES {
            return Err("the patch copies too much data".to_string());
        }
        check_depth(level, source)?;
        if item["op"] == "move" {
            if item["path"] == "" {
                return Err("the whole document cannot be replaced".to_string());
            }
            moved = Some((from, source.clone()));
        }
    }
    json_patch::apply_patch(doc, &json!([item])).inspect_err(|_| {
        // The one operation of two steps: put back what the first one took.
        if let Some((from, value)) = moved {
            let undo = json!([{ "op": "add", "path": from, "value": value }]);
            if let Err(e) = json_patch::apply_patch(doc, &undo) {
                log::error!("a failed move could not be taken back: {e}");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(stored: &Value, patch: Value) -> String {
        apply(stored, &patch, false).expect_err("refused")
    }

    #[test]
    fn every_operation_works_at_any_depth_with_escapes_2972() {
        let stored = json!({"a": {"b/c": 1, "d~e": [1, 2]}, "gone": true});
        let out = apply(
            &stored,
            &json!([
                {"op": "test", "path": "/a/b~1c", "value": 1},
                {"op": "replace", "path": "/a/b~1c", "value": 7},
                {"op": "add", "path": "/a/d~0e/-", "value": 3},
                {"op": "copy", "from": "/a/b~1c", "path": "/copy"},
                {"op": "move", "from": "/a/d~0e", "path": "/list"},
                {"op": "remove", "path": "/gone"},
            ]),
            false,
        )
        .expect("applied");
        assert_eq!(
            out.doc,
            json!({"a": {"b/c": 7}, "copy": 7, "list": [1, 2, 3]})
        );
        assert!(out.discarded.is_empty());
    }

    #[test]
    fn an_instruction_that_cannot_be_applied_refuses_the_patch_2972() {
        let stored = json!({"a": 1, "list": [1]});
        for bad in [
            json!({"op": "replace", "path": "/absent", "value": 1}),
            json!({"op": "remove", "path": "/absent"}),
            json!({"op": "add", "path": "/absent/x", "value": 1}),
            json!({"op": "add", "path": "/list/9", "value": 1}),
            json!({"op": "test", "path": "/a", "value": 2}),
            json!({"op": "copy", "from": "/absent", "path": "/x"}),
            json!({"op": "move", "from": "/a", "path": "/absent/x"}),
            json!({"op": "add", "path": "", "value": {}}),
        ] {
            let why = refused(
                &stored,
                json!([{"op": "add", "path": "/n", "value": 1}, bad]),
            );
            assert!(why.contains("index= 1"), "{bad}: {why}");
        }
    }

    #[test]
    fn what_is_not_a_patch_is_refused_with_and_without_a_report_2972() {
        let good = json!({"op": "add", "path": "/n", "value": 1});
        for bad in [
            json!([]),
            json!("text"),
            json!(null),
            json!([good, 5]),
            json!([good, {"path": "/a", "value": 1}]),
            json!([good, {"op": "bogus", "path": "/a", "value": 1}]),
            json!([good, {"op": "add", "value": 1}]),
            json!([good, {"op": "add", "path": 5, "value": 1}]),
            json!([good, {"op": "add", "path": "a", "value": 1}]),
            json!([good, {"op": "add", "path": "/a"}]),
            json!([good, {"op": "copy", "path": "/a"}]),
        ] {
            for report in [false, true] {
                assert!(apply(&json!({}), &bad, report).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn a_report_names_what_was_discarded_and_the_rest_is_applied_2972() {
        let stored = json!({"a": {"x": 1}, "list": [1, 1]});
        let out = apply(
            &stored,
            &json!([
                {"op": "replace", "path": "/absent", "value": 1},
                {"op": "replace", "path": "/a/x", "value": 2},
                {"op": "move", "from": "/list/0", "path": "/absent/x"},
                {"op": "move", "from": "", "path": "/y"},
                {"op": "move", "from": "/a", "path": ""},
            ]),
            true,
        )
        .expect("applied in part");
        assert_eq!(out.doc, json!({"a": {"x": 2}, "list": [1, 1]}));
        let paths: Vec<&str> = out
            .discarded
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(paths, ["/absent", "/absent/x", "/y", ""]);
        assert!(out.discarded[1]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("index= 2")));
    }

    #[test]
    fn a_failed_test_or_nothing_applied_is_an_error_even_with_a_report_2972() {
        let stored = json!({"a": 1});
        for patch in [
            json!([{"op": "add", "path": "/b", "value": 1}, {"op": "test", "path": "/a", "value": 2}]),
            json!([{"op": "remove", "path": "/absent"}]),
        ] {
            assert!(apply(&stored, &patch, true).is_err(), "{patch}");
        }
    }

    #[test]
    fn copies_cannot_grow_a_document_without_bound_2972() {
        let stored = json!({"a": ["x".repeat(1000)]});
        let double = json!({"op": "copy", "from": "/a", "path": "/a/-"});
        assert!(apply(&stored, &json!([double]), false).is_ok());
        let why = refused(&stored, Value::Array(vec![double; 40]));
        assert!(why.contains("too much"), "{why}");
    }

    #[test]
    fn a_patch_cannot_nest_a_document_too_deeply_2972() {
        let nested = |levels: usize| (0..levels).fold(json!(1), |v, _| json!([v]));
        let add = |path: &str, value: Value| json!([{"op": "add", "path": path, "value": value}]);
        let stored = json!({"a": {}, "deep": nested(40)});
        assert!(apply(&stored, &add("/a/b", nested(62)), false).is_ok());
        for patch in [
            add("/a/b", nested(63)),
            add(&"/a".repeat(65), json!(1)),
            json!([{"op": "copy", "from": "/deep", "path": "/deep".to_string() + &"/0".repeat(39)}]),
            json!({"a": nested(64)}),
        ] {
            assert!(refused(&stored, patch).contains("too deeply"));
        }
    }

    #[test]
    fn a_merge_document_is_applied_as_before() {
        let out = apply(
            &json!({"a": {"x": 1, "y": 2}}),
            &json!({"a": {"x": null}, "b": 1}),
            false,
        )
        .expect("merged");
        assert_eq!(out.doc, json!({"a": {"y": 2}, "b": 1}));
    }

    #[test]
    fn patch_report_is_feature_seven() {
        assert!(wants_report(Some("40")));
        assert!(wants_report(Some("7F")));
        for no in [None, Some(""), Some("4"), Some("80"), Some("zz")] {
            assert!(!wants_report(no), "{no:?}");
        }
    }
}
