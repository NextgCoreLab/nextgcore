//! The URI of a request in a PRINS message.
//!
//! TS 29.573 Table 6.2.5.2.6-1: an encrypted path variable or query parameter is
//! written as `{"encBlockIndex":n}` in the `path` or `queryFragment` string, and
//! `pathQueryProtectInd` says in which of them. The encrypted value is the text
//! as the NF encoded it, so the target NF gets the same URI byte for byte.

use nextgcore_sbi::server::path_segment_refusal;

use crate::prins::{IeLocation, RequestLine};

/// The member name of a reference.
pub(crate) const INDEX: &str = "encBlockIndex";

/// The forms of a UE identity in a path (TS 29.571 `Supi`, `Gpsi`, `Pei`; TS
/// 23.003 §28.7 for a SUCI; TS 29.518 `ueContextId` for a 5G-GUTI).
const UE_IDENTITIES: [&str; 10] = [
    "imsi-", "nai-", "gci-", "gli-", "msisdn-", "extid-", "suci-", "imei-", "imeisv-", "5g-guti-",
];

/// Services with a UE identity right after the version in their URIs
/// (TS 29.503, TS 29.509). It can be any string there, not only a known form.
const UE_FIRST: [&str; 3] = ["nudm-", "nausf-sorprotection", "nausf-upuprotection"];

/// What stands there in their other URIs (TS 29.503).
const NOT_A_UE: [&str; 5] = [
    "shared-data",
    "shared-data-subscriptions",
    "multiple-identifiers",
    "group-data",
    "5g-vn-groups",
];

/// `text` with its percent-encoded octets decoded, for a comparison only.
pub(crate) fn decoded(text: &str) -> String {
    let hex = |b: Option<&u8>| (*b? as char).to_digit(16).map(|d| d as u8);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], hex(bytes.get(at + 1)), hex(bytes.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push(high << 4 | low);
                at += 3;
            }
            (byte, ..) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Which segments of `path` are encrypted: those that have a UE identity in
/// them, and those where one stands by the definition of the API. The names of
/// resources and the references that an NF made up are not.
fn encrypted_segments(segments: &[&str]) -> Vec<bool> {
    let service = segments
        .iter()
        .position(|s| UE_FIRST.iter().any(|name| s.starts_with(name)));
    segments
        .iter()
        .enumerate()
        .map(|(n, segment)| {
            let text = decoded(segment).to_ascii_lowercase();
            let first = service.is_some_and(|at| n == at + 2) && !NOT_A_UE.contains(segment);
            // `{ueContextId}` of Namf_Communication and Namf_MT, `{supi}` of
            // Nsmsf_SMService.
            let context = n > 0 && segments[n - 1] == "ue-contexts";
            !segment.is_empty()
                && (first || context || UE_IDENTITIES.iter().any(|form| text.contains(form)))
        })
        .collect()
}

/// Encrypt the UE identities in the path and every value in the query of `line`.
/// `add` takes a value and returns its index. An error when the URI has the form
/// of a reference in it already.
pub(crate) fn protect(
    line: &mut RequestLine,
    mut add: impl FnMut(String) -> usize,
) -> Result<(), &'static str> {
    let query = line.query_fragment.as_deref().unwrap_or_default();
    if decoded(&line.path).contains(INDEX) || decoded(query).contains(INDEX) {
        return Err("the request URI has an encBlockIndex in it");
    }
    let mut reference = |value: &str| format!("{{\"{INDEX}\":{}}}", add(value.to_string()));
    let mut places = Vec::new();

    let segments: Vec<&str> = line.path.split('/').collect();
    let encrypted = encrypted_segments(&segments);
    if encrypted.contains(&true) {
        let segments = segments.iter().zip(encrypted);
        let written: Vec<String> = segments
            .map(|(segment, encrypt)| match encrypt {
                true => reference(segment),
                false => segment.to_string(),
            })
            .collect();
        line.path = written.join("/");
        places.push(IeLocation::UriPath);
    }

    // A piece without a name is a value.
    let mut any = false;
    let pieces: Vec<String> = query
        .split('&')
        .map(|piece| {
            let (name, value) = match piece.split_once('=') {
                Some((name, value)) => (Some(name), value),
                None => (None, piece),
            };
            if value.is_empty() {
                return piece.to_string();
            }
            any = true;
            let value = reference(value);
            name.map_or(value.clone(), |name| format!("{name}={value}"))
        })
        .collect();
    if any {
        line.query_fragment = Some(pieces.join("&"));
        places.push(IeLocation::UriParam);
    }

    line.path_query_protect_ind = (!places.is_empty()).then_some(places);
    Ok(())
}

/// Put the values back into the URI of `line`. `value` returns the encrypted
/// value with an index. The error has no part of the URI.
pub(crate) fn restore<E: From<String>>(
    line: &mut RequestLine,
    mut value: impl FnMut(usize) -> Result<serde_json::Value, E>,
) -> Result<(), E> {
    let places = line.path_query_protect_ind.take().unwrap_or_default();
    let query = line.query_fragment.as_mut();
    for (text, place, delimiters) in [
        (Some(&mut line.path), IeLocation::UriPath, "/?#"),
        (query, IeLocation::UriParam, "&#"),
    ] {
        let Some(text) = text else { continue };
        let restored = with_values(text, delimiters, &mut value)?;
        match (restored, places.contains(&place)) {
            (Some(restored), true) => *text = restored,
            (None, false) => {}
            _ => {
                return Err(E::from(
                    "pathQueryProtectInd does not agree with the request URI".to_string(),
                ))
            }
        }
        if place == IeLocation::UriPath && places.contains(&place) {
            if let Some(defect) = path_segment_refusal(text) {
                return Err(E::from(format!("the request path has {defect}")));
            }
        }
    }
    Ok(())
}

/// `text` with the values of its references, `None` if it has none. A value is a
/// string without the `delimiters`, which would make another URI of it.
fn with_values<E: From<String>>(
    text: &str,
    delimiters: &str,
    value: &mut impl FnMut(usize) -> Result<serde_json::Value, E>,
) -> Result<Option<String>, E> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut any = false;
    while let Some(at) = rest.find('{') {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let mut json = serde_json::Deserializer::from_str(from).into_iter::<serde_json::Value>();
        let object = json.next().and_then(Result::ok);
        let Some(index) = object.as_ref().and_then(|object| object.get(INDEX)) else {
            // JSON of the NF in a query that is not encrypted.
            out.push('{');
            rest = &from[1..];
            continue;
        };
        let index = index.as_u64().and_then(|index| index.try_into().ok());
        let index = index.ok_or_else(|| E::from("a bad encBlockIndex in the URI".to_string()))?;
        let serde_json::Value::String(put_back) = value(index)? else {
            return Err(E::from("a value of the URI is not a string".to_string()));
        };
        let allowed = |c: char| c.is_ascii_graphic() && !delimiters.contains(c);
        if put_back.is_empty() || !put_back.chars().all(allowed) {
            return Err(E::from("a value does not fit into the URI".to_string()));
        }
        out.push_str(&put_back);
        rest = &from[json.byte_offset()..];
        any = true;
    }
    out.push_str(rest);
    Ok(any.then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(path: &str, query: Option<&str>) -> RequestLine {
        RequestLine {
            method: "GET".to_string(),
            scheme: String::new(),
            authority: String::new(),
            path: path.to_string(),
            protocol_version: "2".to_string(),
            query_fragment: query.map(str::to_string),
            path_query_protect_ind: None,
        }
    }

    fn put_back(line: &mut RequestLine, values: &[serde_json::Value]) -> Result<(), String> {
        restore(line, |index| {
            let value = values.get(index).cloned();
            value.ok_or_else(|| "out of range".to_string())
        })
    }

    #[test]
    fn a_uri_crosses_byte_for_byte_with_its_values_encrypted() {
        for (path, query, sent_path, sent_query) in [
            (
                "/nudm-sdm/v2/imsi-001010000000001/am-data",
                Some("plmn-id=%7B%22mcc%22:%22999%22%7D&supported-features=1"),
                "/nudm-sdm/v2/#/am-data",
                Some("plmn-id=#&supported-features=#"),
            ),
            // By position: a SUPI and a GPSI may be any string.
            (
                "/nudm-uecm/v1/some.user/registrations",
                None,
                "/nudm-uecm/v1/#/registrations",
                None,
            ),
            (
                "/api/nudm-sdm/v2/x/nssai",
                None,
                "/api/nudm-sdm/v2/#/nssai",
                None,
            ),
            (
                "/nausf-sorprotection/v1/x/ue-sor",
                None,
                "/nausf-sorprotection/v1/#/ue-sor",
                None,
            ),
            (
                "/namf-comm/v1/ue-contexts/x/transfer",
                None,
                "/namf-comm/v1/ue-contexts/#/transfer",
                None,
            ),
            // By form, anywhere, also percent-encoded and as a part of a segment.
            ("/cb/v1/IMSI%2D001010000000001", None, "/cb/v1/#", None),
            ("/cb/%35g-guti-99970x/n", None, "/cb/#/n", None),
            ("/cb/sm-imsi-00101-5", None, "/cb/#", None),
            ("/cb/suci-0-999-70-0-0-0-1", None, "/cb/#", None),
            // Resource names and references stay readable.
            (
                "/nudm-sdm/v2/shared-data",
                Some("shared-data-ids=a,b"),
                "/nudm-sdm/v2/shared-data",
                Some("shared-data-ids=#"),
            ),
            (
                "/nsmf-pdusession/v1/pdu-sessions/17/modify",
                None,
                "/nsmf-pdusession/v1/pdu-sessions/17/modify",
                None,
            ),
            ("/x", Some("a=&&b&c=d=e"), "/x", Some("a=&&#&c=#")),
            ("/x", Some(""), "/x", Some("")),
            ("", None, "", None),
        ] {
            let sent_as_was = line(path, query);
            let mut sent = sent_as_was.clone();
            let mut values = Vec::new();
            let add = |value: String| {
                values.push(serde_json::json!(value));
                values.len() - 1
            };
            protect(&mut sent, add).unwrap();
            let mut n = 0;
            let mut wanted = |text: &str| {
                let mut out = text.to_string();
                while out.contains('#') {
                    out = out.replacen('#', &format!("{{\"encBlockIndex\":{n}}}"), 1);
                    n += 1;
                }
                out
            };
            assert_eq!(sent.path, wanted(sent_path));
            assert_eq!(sent.query_fragment, sent_query.map(&mut wanted));
            let mut places = Vec::new();
            if sent_path.contains('#') {
                places.push(IeLocation::UriPath);
            }
            if sent_query.is_some_and(|q| q.contains('#')) {
                places.push(IeLocation::UriParam);
            }
            let places = (!places.is_empty()).then_some(places);
            assert_eq!(sent.path_query_protect_ind, places, "{path}");

            put_back(&mut sent, &values).unwrap();
            assert_eq!(sent.path, sent_as_was.path);
            assert_eq!(sent.query_fragment, sent_as_was.query_fragment);
        }
    }

    #[test]
    fn a_uri_of_an_nf_has_no_reference_in_it() {
        for (path, query) in [
            (r#"/x/{"encBlockIndex":0}"#, None),
            ("/x/%7B%22encBlockIndex%22:0%7D", None),
            ("/x/%7b%22%65ncBlockIndex%22%3A0%7d", None),
            ("/x", Some(r#"a={"encBlockIndex":0}"#)),
            ("/x", Some("a=%7B%22encBlockInde%78%22:0%7D")),
        ] {
            let refused = protect(&mut line(path, query), |_| unreachable!());
            assert!(refused.is_err(), "{path} {query:?}");
        }
    }

    #[test]
    fn values_that_do_not_fit_are_refused() {
        let both = || Some(vec![IeLocation::UriPath, IeLocation::UriParam]);
        let path = || Some(vec![IeLocation::UriPath]);
        let query = || Some(vec![IeLocation::UriParam]);
        let reference = r#"{"encBlockIndex":0}"#;
        let in_path = format!("/a/{reference}/b");
        let in_query = format!("a={reference}");
        let ok = serde_json::json!("v");
        for (what, at, asked, places, value) in [
            ("no place", in_path.as_str(), None, None, ok.clone()),
            ("another place", &in_path, None, query(), ok.clone()),
            (
                "the query is not named",
                &in_path,
                Some(in_query.as_str()),
                path(),
                ok.clone(),
            ),
            (
                "nothing in the query",
                &in_path,
                Some("a=b"),
                both(),
                ok.clone(),
            ),
            ("nothing in the path", "/a", None, path(), ok.clone()),
            (
                "out of range",
                r#"/a/{"encBlockIndex":1}"#,
                None,
                path(),
                ok.clone(),
            ),
            (
                "negative",
                r#"/a/{"encBlockIndex":-1}"#,
                None,
                path(),
                ok.clone(),
            ),
            (
                "text",
                r#"/a/{"encBlockIndex":"0"}"#,
                None,
                path(),
                ok.clone(),
            ),
            ("a number", &in_path, None, path(), serde_json::json!(1)),
            ("empty", &in_path, None, path(), serde_json::json!("")),
            ("a slash", &in_path, None, path(), serde_json::json!("a/b")),
            ("a query", &in_path, None, path(), serde_json::json!("a?b")),
            (
                "a fragment",
                &in_path,
                None,
                path(),
                serde_json::json!("a#b"),
            ),
            (
                "a dot segment",
                &in_path,
                None,
                path(),
                serde_json::json!(".."),
            ),
            (
                "an encoded one",
                &in_path,
                None,
                path(),
                serde_json::json!("%2E."),
            ),
            ("a space", &in_path, None, path(), serde_json::json!("a b")),
            (
                "a line",
                &in_path,
                None,
                path(),
                serde_json::json!("a\r\nb"),
            ),
            (
                "a parameter",
                "/a",
                Some(&in_query),
                query(),
                serde_json::json!("a&b"),
            ),
        ] {
            let mut message = line(at, asked);
            message.path_query_protect_ind = places;
            assert!(put_back(&mut message, &[value]).is_err(), "{what}");
        }

        // JSON in a query that the peer left readable, next to a reference.
        let mut message = line("/a", Some(&format!(r#"x=[{{"sst":1}}]&{in_query}"#)));
        message.path_query_protect_ind = query();
        put_back(&mut message, &[serde_json::json!("b/c?d")]).unwrap();
        assert_eq!(message.query_fragment.unwrap(), r#"x=[{"sst":1}]&a=b/c?d"#);
    }
}
