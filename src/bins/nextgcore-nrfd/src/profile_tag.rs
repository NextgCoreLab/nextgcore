//! The entity tag of an NF profile (TS 29.510 §6.1.2.2.4, §6.1.2.2.5; RFC 9110 §8.8.3).

use nextgcore_nrfd::nnrf_handler::with_services_as;
use nextgcore_sbi::message::SbiResponse;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The strong tag of a profile in the form `document` has it. It is of the content, so it is
/// the same after a restart.
fn tag_of(document: &Value) -> String {
    format!("\"{:x}\"", Sha256::digest(document.to_string()))
}

/// `response` with `document` and its tag.
pub(super) fn answer(response: SbiResponse, document: &Value) -> SbiResponse {
    let status = response.status;
    response
        .with_json_body(document)
        .unwrap_or_else(|_| SbiResponse::with_status(status))
        .with_header("ETag", tag_of(document))
}

/// Whether the `If-Match` field `wanted` has the tag of `stored`, in any of the forms the
/// NRF answers it in: as the NF registered it, or with the services as an array or a map. A
/// weak tag never matches (RFC 9110 §13.1.1).
pub(super) fn matches(wanted: &str, stored: &Value) -> bool {
    let mut wanted = wanted.split(',').map(str::trim);
    let forms = || {
        let other = [false, true].map(|as_map| with_services_as(stored, as_map));
        [tag_of(stored), tag_of(&other[0]), tag_of(&other[1])]
    };
    let tags = std::cell::LazyCell::new(forms);
    wanted.any(|tag| tag == "*" || tags.iter().any(|t| t == tag))
}

/// Whether an NFUpdate is a Heart-Beat (TS 29.510 §5.2.2.3.2): it sets `nfStatus` to
/// REGISTERED or UNDISCOVERABLE, and beside it at most the load. Its answer has no tag.
pub(super) fn is_heartbeat(patch: &Value) -> bool {
    let is_alive = |status: Option<&Value>| {
        let status = status.and_then(Value::as_str);
        matches!(status, Some("REGISTERED" | "UNDISCOVERABLE"))
    };
    let is_load = |name: &str| matches!(name, "load" | "loadTimeStamp");
    if let Some(attributes) = patch.as_object() {
        return is_alive(attributes.get("nfStatus"))
            && attributes.keys().all(|n| n == "nfStatus" || is_load(n));
    }
    let operations = patch.as_array().map_or(&[][..], Vec::as_slice);
    let path = |operation: &Value| {
        let path = operation.get("path").and_then(Value::as_str);
        path.unwrap_or_default().to_string()
    };
    let of_the_load = |path: &str| match path.split('/').collect::<Vec<_>>()[..] {
        ["", name] => is_load(name),
        ["", "nfServices" | "nfServiceList", _, name] => is_load(name),
        _ => false,
    };
    let sets = |operation: &Value| {
        let op = operation.get("op").and_then(Value::as_str);
        matches!(op, Some("add" | "replace"))
    };
    operations.iter().any(|o| path(o) == "/nfStatus")
        && operations.iter().all(|o| {
            let path = path(o);
            sets(o) && (of_the_load(&path) || path == "/nfStatus" && is_alive(o.get("value")))
        })
}
