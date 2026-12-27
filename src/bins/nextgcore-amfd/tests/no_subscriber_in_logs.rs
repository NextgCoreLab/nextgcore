//! #2654, #2656: at info level and above amfd logs no SUPI, SUCI, GPSI or PEI, only the name
//! that `nextgcore_sbi::log_redact::log_ue` gives the UE. This reads the sources, so it also
//! holds for a line added later.

use std::path::Path;

/// What this crate calls an identity
const IDENTITIES: [&str; 7] = [
    "supi",
    "suci",
    "gpsi",
    "pei",
    "ue_context_id",
    "in_progress_supi",
    "imsi",
];

/// The `log::<level>!(...)` calls of `source` at info level and above, without its unit
/// tests.
fn info_and_above(source: &str) -> Vec<&str> {
    let code = source.split("\nmod tests {").next().unwrap();
    let mut found = Vec::new();
    for level in ["log::info!(", "log::warn!(", "log::error!("] {
        for (at, _) in code.match_indices(level) {
            let (mut depth, mut quoted, mut before) = (0, false, ' ');
            let end = code[at..].find(|c| {
                if c == '"' && before != '\\' {
                    quoted = !quoted;
                } else if !quoted {
                    depth += i32::from(c == '(') - i32::from(c == ')');
                }
                before = c;
                c == ')' && !quoted && depth == 0
            });
            found.push(&code[at..at + end.expect("the end of the call")]);
        }
    }
    found
}

/// What `call` prints: its arguments, and of its text only what is in braces.
fn printed(call: &str) -> String {
    let (mut quoted, mut braces, mut before) = (false, false, ' ');
    let mut out = String::new();
    for c in call.chars() {
        match c {
            '"' if before != '\\' => quoted = !quoted,
            '{' if quoted => braces = true,
            '}' if quoted => braces = false,
            _ => {}
        }
        out.push(if !quoted || braces { c } else { ' ' });
        before = c;
    }
    out
}

/// Whether `call` prints an identity other than through `log_ue` or `log_name`.
fn names_the_subscriber(call: &str) -> bool {
    let mut rest = printed(call);
    for name in ["log_ue(", "log_name("] {
        while let Some(at) = rest.find(name) {
            let mut depth = 0;
            let len = rest[at..].find(|c| {
                depth += i32::from(c == '(') - i32::from(c == ')');
                c == ')' && depth == 0
            });
            rest.replace_range(at..=at + len.expect("the end of the argument"), " ");
        }
    }
    // That there is one says nothing of it.
    let rest = rest.replace("gpsi.is_some()", "");
    rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| IDENTITIES.contains(&word))
}

fn check(dir: &Path, calls: &mut usize, names: &mut usize) {
    for file in std::fs::read_dir(dir).unwrap() {
        let path = file.unwrap().path();
        if path.is_dir() {
            if !path.ends_with("tests") {
                check(&path, calls, names);
            }
            continue;
        }
        if path.to_string_lossy().ends_with("_tests.rs") {
            continue;
        }
        for call in info_and_above(&std::fs::read_to_string(&path).unwrap()) {
            *calls += 1;
            *names += usize::from(call.contains("log_ue(") || call.contains("log_name("));
            assert!(!names_the_subscriber(call), "{}: {call}", path.display());
        }
    }
}

#[test]
fn no_line_at_info_or_above_names_the_subscriber_2656() {
    let (mut calls, mut names) = (0, 0);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    check(&src, &mut calls, &mut names);
    assert!(calls > 900 && names > 80, "{calls} calls, {names} names");
}

#[test]
fn a_line_with_the_subscriber_is_found_2656() {
    for (source, found) in [
        (r#"log::info!("[{supi}] hello");"#, true),
        (r#"log::info!("for {supi:?}");"#, true),
        ("log::warn!(\n    \"[{}] (hello\",\n    ue.suci\n);", true),
        (r#"log::error!("{ue}: {pei}", ue = log_ue(supi));"#, true),
        (
            r#"log::info!("[{ue}] no supi", ue = log_ue(&a.supi));"#,
            false,
        ),
        (
            r#"log::info!("[{}] hello", log_name(ue.supi.as_deref()));"#,
            false,
        ),
    ] {
        let calls = info_and_above(source);
        assert_eq!(calls.len(), 1);
        assert_eq!(names_the_subscriber(calls[0]), found, "{source}");
    }
    assert!(info_and_above(r#"log::debug!("{supi}");"#).is_empty());
}
