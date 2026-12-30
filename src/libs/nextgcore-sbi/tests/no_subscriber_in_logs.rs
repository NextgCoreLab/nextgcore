//! #3878: at info level and above no NF logs the identity of a subscriber (SUPI, SUCI,
//! GPSI, external identifier, PEI) or a request path that can have one in it. A line names
//! the UE with `log_ue`, and a path goes through `log_redact`. This reads the sources of
//! all NFs and libraries, so it also holds for a line, a file or an NF added later.

#[path = "source_scan/mod.rs"]
mod source_scan;

use std::path::Path;

/// What stands between the `_` of a name for an identity: `supi`, `in_progress_supi`.
const IDENTITY_PARTS: [&str; 11] = [
    "supi", "supis", "suci", "gpsi", "gpsis", "pei", "imsi", "msisdn", "imei", "imeisv", "extid",
];

/// Whole names for an identity.
const IDENTITY_NAMES: [&str; 7] = [
    "ue_id",
    "ue_ids",
    "ue_identity",
    "ue_context_id",
    "external_id",
    "external_ids",
    "app_layer_id",
];

/// Names for a path. It is that of a request in a line that shows the method, too, and
/// otherwise a file, a setting or a resource.
const PATHS: [&str; 3] = ["uri", "path", "url"];

/// What makes of an identity or a path something that a line may show.
const HELPERS: [&str; 10] = [
    "log_ue(",
    "log_name(",
    "ue_ref(",
    "path_without_ue(",
    "redact_",
    "logged_",
    "loggable_",
    "sbi_service(",
    // Lines of amfd that have `log_ue` inside.
    "paging_sent_line(",
    "page_answered_line(",
];

/// Names that are no identity in a crate.
const NOT_AN_IDENTITY: [(&str, &str); 2] = [
    // The number of the UE in the AMF.
    ("nextgcore-amfd", "ue_id"),
    ("nextgcore-udmd", "supi_type"),
];

/// Not done yet: 4G functions (#3881).
const NOT_YET: [&str; 3] = ["nextgcore-hssd", "nextgcore-mmed", "nextgcore-sgwcd"];

/// Lines of a demo that its scripts read (#3882).
const DEMOS: [&str; 2] = [
    "nextgcore-nefd/ueid.rs",
    "nextgcore-pcfd/congestion_loop.rs",
];

/// The text from the opening parenthesis at the start of `text` to the closing one.
fn arguments(text: &str) -> &str {
    let (mut depth, mut quoted, mut escaped) = (0, false, false);
    let end = text.find(|c| {
        if quoted {
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
            return false;
        }
        quoted = c == '"';
        depth += i32::from(c == '(') - i32::from(c == ')');
        depth == 0
    });
    &text[..=end.expect("the end of the call")]
}

/// The arguments of the calls in `code` that log at info level or above.
fn info_and_above(code: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for level in ["info!(", "warn!(", "error!("] {
        for (at, _) in code.match_indices(level) {
            found.push(arguments(&code[at + level.len() - 1..]));
        }
    }
    for (at, name) in code.match_indices("demo_log!(") {
        let call = arguments(&code[at + name.len() - 1..]);
        let level = call[1..].trim_start();
        if ["info,", "warn,", "error,"]
            .iter()
            .any(|l| level.starts_with(l))
        {
            found.push(call);
        }
    }
    found
}

/// What a call prints: its arguments, and of its text only the names in braces.
fn printed(call: &str) -> String {
    let (mut quoted, mut escaped, mut braces, mut format) = (false, false, false, false);
    let mut out = String::new();
    for c in call.chars() {
        let mut shown = !quoted || (braces && !format);
        if quoted {
            match c {
                '"' if !escaped => (quoted, braces) = (false, false),
                '{' => (braces, format) = (!braces, false),
                '}' => braces = false,
                ':' => format = true,
                _ => {}
            }
            escaped = !escaped && c == '\\';
            shown &= c != '{' && c != '}' && c != ':';
        } else {
            quoted = c == '"';
            shown = !quoted;
        }
        out.push(if shown { c } else { ' ' });
    }
    out
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `code` without the calls of [`HELPERS`], and without the names that stand for the
/// result of one: the `ue` of `ue = log_ue(supi)`.
fn without_helpers(code: &str) -> String {
    let mut rest = code.to_string();
    for helper in HELPERS {
        while let Some(at) = rest.find(helper) {
            let start = rest[..at]
                .trim_end_matches(|c| is_name(c) || c == ':')
                .len();
            // A prefix of the name of a variable: it has the result.
            let open = rest[at..].find(|c| !is_name(c)).map(|n| at + n);
            let end = match open {
                Some(open) if rest[open..].starts_with('(') => {
                    open + arguments(&rest[open..]).len()
                }
                Some(open) => open,
                None => rest.len(),
            };
            let before = rest[..start].trim_end().strip_suffix('=');
            let name = before.map(|b| {
                let b = b.trim_end();
                b[b.trim_end_matches(is_name).len()..].to_string()
            });
            rest.replace_range(start..end, " ");
            if let Some(name) = name.filter(|name| !name.is_empty()) {
                let words = rest.split_inclusive(|c| !is_name(c));
                rest = words
                    .map(|w| match w.strip_prefix(name.as_str()) {
                        Some(tail) if !tail.starts_with(is_name) => tail,
                        _ => w,
                    })
                    .collect();
            }
        }
    }
    rest
}

/// The names in `call` that put an identity or a path in the log, in the crate `of`.
fn leaks(of: &str, call: &str) -> Vec<String> {
    let mut rest = without_helpers(&printed(call));
    // That there is one, or how many, says nothing of it.
    for property in ["is_some()", "is_none()", "is_empty()", "len()"] {
        while let Some(at) = rest.find(&format!(".{property}")) {
            let start = rest[..at].trim_end_matches(|c| is_name(c) || c == '.');
            let start = start.len();
            rest.replace_range(start..at + 1 + property.len(), " ");
        }
    }
    let of_a_request = rest.split(|c| !is_name(c)).any(|w| w == "method");
    rest.split(|c| !is_name(c))
        .filter(|w| {
            IDENTITY_NAMES.contains(w)
                || w.split('_').any(|part| IDENTITY_PARTS.contains(&part))
                || PATHS.contains(w) && of_a_request
        })
        .filter(|w| !NOT_AN_IDENTITY.contains(&(of, w)))
        .map(str::to_string)
        .collect()
}

#[test]
fn no_line_at_info_or_above_has_an_identity_3878() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut calls, mut found, mut not_yet) = (0, Vec::new(), Vec::new());
    for kind in ["bins", "libs"] {
        for of in std::fs::read_dir(src.join(kind)).unwrap().flatten() {
            let (dir, of) = (of.path().join("src"), of.file_name());
            let of = of.to_string_lossy();
            if !dir.is_dir() {
                continue;
            }
            for (file, function, code) in source_scan::functions_under(&dir, &of) {
                for call in info_and_above(&code) {
                    calls += 1;
                    let names = leaks(&of, call);
                    if names.is_empty() {
                        continue;
                    }
                    let excused = NOT_YET.iter().chain(&DEMOS);
                    match excused.copied().find(|e| *e == of || *e == file) {
                        Some(excused) => not_yet.push(excused),
                        None => found.push(format!("{file}, fn {function}: {names:?} in {call}")),
                    }
                }
            }
        }
    }
    assert!(calls > 3000, "only {calls} calls: is this the source tree?");
    assert!(
        found.is_empty(),
        "name the UE with log_ue, and show a path through log_redact:\n{}",
        found.join("\n")
    );
    for name in NOT_YET.iter().chain(&DEMOS) {
        assert!(
            not_yet.contains(name),
            "{name} is clean: take it off the list"
        );
    }
}

#[test]
fn a_line_with_an_identity_is_found_3878() {
    for (code, names) in [
        (r#"log::info!("[{supi}] hello");"#, vec!["supi"]),
        (r#"info!("for {gpsi:?}");"#, vec!["gpsi"]),
        ("log::warn!(\n\"[{}] (hello\",\nue.suci\n);", vec!["suci"]),
        (
            r#"log::error!("{ue}: {pei}", ue = log_ue(supi));"#,
            vec!["pei"],
        ),
        (
            r#"log::error!("{} {}", log_ue(&a.supi), a.supi);"#,
            vec!["supi"],
        ),
        (
            r#"log::warn!("{} {}", req.method(), req.uri().path());"#,
            vec!["uri", "path"],
        ),
        (r#"log::info!("Configuration read from {path}");"#, vec![]),
        (r#"log::warn!("Unknown: {method} {uri}");"#, vec!["uri"]),
        (r#"demo_log!(info, KEY, "supi={supi}");"#, vec!["supi"]),
        (
            r#"log::info!("{ue}: no supi", ue = log_ue(&a.supi));"#,
            vec![],
        ),
        (
            r#"log::info!("[{supi}] x", supi = context::log_ue(&supi));"#,
            vec![],
        ),
        (
            r#"log::info!("{uri}", uri = log_redact::redact_uri(uri));"#,
            vec![],
        ),
        (
            r#"log::info!("to {logged_uri}: {}", supi.is_some());"#,
            vec![],
        ),
        (r#"log::info!("{{supi}} {n:supi$}");"#, vec![]),
    ] {
        let calls = info_and_above(code);
        assert_eq!(calls.len(), 1, "{code}");
        assert_eq!(leaks("", calls[0]), names, "{code}");
    }
    for below in [
        r#"log::debug!("{supi}");"#,
        r#"demo_log!(debug, KEY, "{supi}");"#,
    ] {
        assert!(info_and_above(below).is_empty(), "{below}");
    }
}
