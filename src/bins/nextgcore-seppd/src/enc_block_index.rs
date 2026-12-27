//! A request of an NF whose JSON has a member `encBlockIndex` in it.
//!
//! That is the name of a reference to an encrypted value in a PRINS message, so the
//! sending SEPP refuses such a request (TS 33.501 §5.9.3.2, TS 29.500 §6.10.8.2).

use nextgcore_sbi::multipart;

use crate::prins::{content_type, is_json, is_multipart};
use crate::request_uri::{decoded, INDEX};

/// The `param` of the `InvalidParam` (TS 29.571 §5.2.4.2) for the first place with such a
/// member: in the body, in a query parameter or in a header with JSON.
pub(crate) fn find(url: &str, headers: &[(String, String)], body: Option<&[u8]>) -> Option<String> {
    if let Some(param) = body.and_then(|body| in_body(headers, body)) {
        return Some(param);
    }
    let query = url.split_once('?').map_or("", |(_, query)| query);
    let in_query = query.split('&').find_map(|piece| {
        let (name, value) = piece.split_once('=')?;
        in_text(&decoded(value)).then(|| format!("query: {name}"))
    });
    in_query.or_else(|| {
        let mut headers = headers.iter();
        let found = headers.find(|(_, value)| in_text(value));
        found.map(|(name, _)| format!("header: {name}"))
    })
}

fn in_body(headers: &[(String, String)], body: &[u8]) -> Option<String> {
    let media_type = content_type(headers.iter().map(|(k, v)| (k, v)));
    match media_type {
        Some(t) if is_multipart(t) => {
            let message = multipart::decode(t, body).ok()?;
            let of_parts = message
                .parts
                .iter()
                .filter(|part| part.content_type.as_deref().is_some_and(is_json));
            message
                .json
                .iter()
                .map(|json| json.as_bytes())
                .chain(of_parts.map(|part| &part.data[..]))
                .find_map(in_json)
        }
        Some(t) if !is_json(t) => None,
        _ => in_json(body),
    }
}

/// Whether the value of a parameter or a header is JSON with such a member.
fn in_text(value: &str) -> bool {
    value.trim_start().starts_with(['{', '[']) && has_member(value.as_bytes())
}

/// The JSON pointer of such a member (RFC 6901), or its name where there is no pointer,
/// because `json` is not valid or an object has two members with one name.
fn in_json(json: &[u8]) -> Option<String> {
    has_member(json).then(|| {
        let value = serde_json::from_slice(json).unwrap_or_default();
        pointer(&value).unwrap_or_else(|| INDEX.to_string())
    })
}

/// Whether `json` has such a member, at any depth and also if it is not valid JSON: what
/// another parser makes of that is not known.
fn has_member(json: &[u8]) -> bool {
    let mut at = 0;
    while let Some(start) = json[at..].iter().position(|b| *b == b'"') {
        let start = at + start;
        let mut end = start + 1;
        while json.get(end).is_some_and(|b| *b != b'"') {
            end += if json[end] == b'\\' { 2 } else { 1 };
        }
        let Some(string) = json.get(start..=end) else {
            return false;
        };
        at = end + 1;
        let next = json[at..].iter().find(|b| !b.is_ascii_whitespace());
        // As a string: its characters can be written as escapes.
        if next == Some(&b':')
            && string.len() >= INDEX.len()
            && serde_json::from_slice::<String>(string).is_ok_and(|name| name == INDEX)
        {
            return true;
        }
    }
    false
}

fn pointer(value: &serde_json::Value) -> Option<String> {
    use serde_json::Value::{Array, Object};
    match value {
        Object(members) if members.contains_key(INDEX) => Some(format!("/{INDEX}")),
        Object(members) => members.iter().find_map(|(name, value)| {
            let name = name.replace('~', "~0").replace('/', "~1");
            pointer(value).map(|rest| format!("/{name}{rest}"))
        }),
        Array(items) => {
            let mut items = items.iter().enumerate();
            items.find_map(|(n, item)| pointer(item).map(|rest| format!("/{n}{rest}")))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(content_type: &str, body: &[u8]) -> Option<String> {
        let headers = [("content-type".to_string(), content_type.to_string())];
        find("/x", &headers, Some(body))
    }

    #[test]
    fn a_member_is_found_wherever_it_is_2956() {
        let deep = format!("{}{{\"encBlockIndex\":1}}", "[".repeat(5000));
        for (body, wanted) in [
            (r#"{"encBlockIndex":0}"#, Some("/encBlockIndex")),
            (
                r#"{"a":[1,{"b/c":{"encBlockIndex" : "x"}}]}"#,
                Some("/a/1/b~1c/encBlockIndex"),
            ),
            (
                r#"{"a":{"enc\u0042lock\u0049ndex":0}}"#,
                Some("/a/encBlockIndex"),
            ),
            (r#"{"a\"":"\\","encBlockIndex":0}"#, Some("/encBlockIndex")),
            // The parser of this SEPP takes none of these, or drops the member.
            (r#"{"a":{"encBlockIndex":0},"a":1}"#, Some("encBlockIndex")),
            (r#"{"encBlockIndex":0"#, Some("encBlockIndex")),
            (&deep, Some("encBlockIndex")),
            // A value, a part of a name, and another name.
            (r#"{"a":"encBlockIndex","b":["encBlockIndex"]}"#, None),
            (r#"{"a":"\"encBlockIndex\":0"}"#, None),
            (
                r#"{"encBlockIndex2":0,"encblockindex":0,"a.encBlockIndex":0}"#,
                None,
            ),
            (r#"{"a":"encBlockIndex"#, None),
            ("{\"a\\", None),
            ("", None),
        ] {
            let what = &body[..body.len().min(60)];
            for media_type in [
                "application/json",
                "Application/Problem+JSON; charset=utf-8",
            ] {
                assert_eq!(
                    found(media_type, body.as_bytes()).as_deref(),
                    wanted,
                    "{what}"
                );
            }
            let bare = find("/x", &[], Some(body.as_bytes()));
            assert_eq!(bare.as_deref(), wanted, "{what}");
            assert_eq!(found("text/plain", body.as_bytes()), None, "{what}");
        }
    }

    #[test]
    fn every_json_part_is_looked_into_2956() {
        let body = |json: &str, other: &str| {
            format!(
                "--b\r\nContent-Type: application/json\r\n\r\n{json}\r\n--b\r\nContent-Id: p\r\n\
                 Content-Type: {other}\r\n\r\n{{\"encBlockIndex\":0}}\r\n--b--\r\n"
            )
        };
        let media_type = "multipart/related; boundary=b";
        let member = r#"{"a":{"encBlockIndex":0}}"#;
        for (body, wanted) in [
            (
                body(member, "application/vnd.3gpp.ngap"),
                Some("/a/encBlockIndex"),
            ),
            (body("{}", "application/vnd.3gpp.ngap"), None),
            (
                body("{}", "application/merge-patch+json"),
                Some("/encBlockIndex"),
            ),
        ] {
            assert_eq!(
                found(media_type, body.as_bytes()).as_deref(),
                wanted,
                "{body}"
            );
        }
    }

    #[test]
    fn parameters_and_headers_can_have_json_2956() {
        let header = |value: &str| {
            let name = "3gpp-Sbi-Discovery-snssais".to_string();
            find("/x", &[(name, value.to_string())], None)
        };
        let wanted = Some("header: 3gpp-Sbi-Discovery-snssais");
        assert_eq!(header(r#" [{"encBlockIndex":0}]"#).as_deref(), wanted);
        assert_eq!(header(r#"[{"sst":1}]"#), None);
        assert_eq!(header(r#"W/"encBlockIndex":"#), None);

        let query = |url: &str| find(url, &[], None);
        let url = "/x?a=1&snssais=%5B%7B%22encBlock%49ndex%22%3A0%7D%5D";
        assert_eq!(query(url).as_deref(), Some("query: snssais"));
        assert_eq!(query("/x?a=1&snssais=%5B%7B%22sst%22%3A0%7D%5D"), None);
    }
}
