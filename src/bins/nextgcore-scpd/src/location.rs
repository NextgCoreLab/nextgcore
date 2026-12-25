//! The `Location` of an answer after the SCP changed the target of the request
//! (TS 29.500 §6.10.4).

use nextgcore_sbi::message::UriComponents;

use crate::proxy::ApiRoot;

/// The absolute URI for a `Location` that is a relative reference, or `None` when
/// it is absolute already. The base is the URI that the producer was sent:
/// `request_uri`, behind the apiRoot `target` (RFC 3986 §5.2).
///
/// A producer behind a deployment prefix can leave the prefix out, as it does not
/// see it. A path that begins with the name of the API gets it back.
pub fn absolute_location(location: &str, target: &ApiRoot, request_uri: &str) -> Option<String> {
    let location = location.trim();
    if has_scheme(location) {
        return None;
    }
    if location.starts_with("//") {
        return Some(format!("{}:{location}", target.scheme));
    }
    let base = format!("{}{}", target.prefix, path_of(request_uri));
    let (path, suffix) = location.split_at(path_of(location).len());
    let path = if path.is_empty() {
        base
    } else if path.starts_with('/') {
        let api = UriComponents::parse(request_uri).api_name;
        let is_api_path = api.is_some_and(|api| path.split('/').nth(1) == Some(api.as_str()));
        if is_api_path {
            format!("{}{path}", target.prefix)
        } else {
            path.to_string()
        }
    } else {
        let directory = &base[..base.rfind('/').map_or(0, |i| i + 1)];
        format!("{directory}{path}")
    };
    Some(format!(
        "{}{}{suffix}",
        target.authority_key(),
        without_dot_segments(&path)
    ))
}

/// Whether a URI reference begins with a scheme (RFC 3986 §3.1).
fn has_scheme(reference: &str) -> bool {
    let end = reference.find([':', '/', '?', '#']);
    end.is_some_and(|end| {
        reference[end..].starts_with(':')
            && reference.starts_with(|c: char| c.is_ascii_alphabetic())
            && reference[..end]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    })
}

fn path_of(reference: &str) -> &str {
    &reference[..reference.find(['?', '#']).unwrap_or(reference.len())]
}

/// RFC 3986 §5.2.4, for a path that begins with `/`.
fn without_dot_segments(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    for (i, segment) in segments.iter().enumerate() {
        match *segment {
            "." | ".." => {
                if *segment == ".." {
                    kept.pop();
                }
                // The last one leaves the slash before it.
                if i + 1 == segments.len() {
                    kept.push("");
                }
            }
            other => kept.push(other),
        }
    }
    format!("/{}", kept.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(location: &str, target: &str) -> Option<String> {
        let target = ApiRoot::parse(target).expect("apiRoot");
        absolute_location(location, &target, "/nudm-uecm/v1/imsi-1/registrations?a=b")
    }

    #[test]
    fn a_relative_reference_is_resolved_against_the_target() {
        for (location, expected) in [
            (
                "/nudm-uecm/v1/imsi-1/registrations/7",
                "/nudm-uecm/v1/imsi-1/registrations/7",
            ),
            ("registrations/7", "/nudm-uecm/v1/imsi-1/registrations/7"),
            ("./7?x=1", "/nudm-uecm/v1/imsi-1/7?x=1"),
            ("../imsi-2/7", "/nudm-uecm/v1/imsi-2/7"),
            ("7/a:b", "/nudm-uecm/v1/imsi-1/7/a:b"),
            ("?x=1", "/nudm-uecm/v1/imsi-1/registrations?x=1"),
            ("..", "/nudm-uecm/v1/"),
            ("/../../x", "/x"),
        ] {
            assert_eq!(
                resolved(location, "http://10.0.0.1:8080"),
                Some(format!("http://10.0.0.1:8080{expected}")),
                "{location}"
            );
        }
        assert_eq!(
            resolved("//other:1/x", "https://udm").as_deref(),
            Some("https://other:1/x")
        );
        assert_eq!(
            resolved("/x", "http://[2001:db8::1]:8080").as_deref(),
            Some("http://[2001:db8::1]:8080/x")
        );
    }

    /// The prefix of the target is there once, whether the producer wrote it or not.
    #[test]
    fn the_deployment_prefix_is_kept() {
        for location in [
            "/nudm-uecm/v1/imsi-1/registrations/7",
            "/udm/a/nudm-uecm/v1/imsi-1/registrations/7",
            "registrations/7",
        ] {
            assert_eq!(
                resolved(location, "http://h:1/udm/a").as_deref(),
                Some("http://h:1/udm/a/nudm-uecm/v1/imsi-1/registrations/7"),
                "{location}"
            );
        }
    }

    #[test]
    fn an_absolute_uri_stays() {
        for location in ["http://h/x", "HTTPS://h/x", "urn:uuid:1"] {
            assert_eq!(resolved(location, "http://10.0.0.1:8080"), None);
        }
    }
}
