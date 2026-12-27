//! #3549: at info level and above pcfd logs no SUPI, SUCI or GPSI, only the name that
//! `nextgcore_sbi::log_redact::log_ue` gives the UE. This reads the sources, so it also
//! holds for a line added later.

use std::path::Path;

/// What this crate calls an identity
const IDENTITIES: [&str; 7] = [
    "supi",
    "suci",
    "supi_or_suci",
    "ue_id",
    "ue_identity",
    "gpsi",
    "pei",
];

/// The `log::<level>!(...)` calls of `source` at info level and above, without its unit
/// tests.
fn info_and_above(source: &str) -> Vec<&str> {
    let code = source.split("#[cfg(test)]\nmod tests").next().unwrap();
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

/// Whether `call` has an identity other than as the argument of `log_ue`.
fn names_the_subscriber(call: &str) -> bool {
    let mut parts = call.split("log_ue(");
    let mut rest = parts.next().unwrap().to_string();
    for part in parts {
        rest.push_str(part.split_once(')').expect("the end of log_ue").1);
    }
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
        for call in info_and_above(&std::fs::read_to_string(&path).unwrap()) {
            *calls += 1;
            *names += call.matches("log_ue(").count();
            assert!(!names_the_subscriber(call), "{}: {call}", path.display());
        }
    }
}

#[test]
fn no_line_at_info_or_above_names_the_subscriber_3549() {
    let (mut calls, mut names) = (0, 0);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    check(&src, &mut calls, &mut names);
    assert!(calls > 250 && names > 45, "{calls} calls, {names} names");
}

#[test]
fn a_line_with_the_subscriber_is_found_3549() {
    for (source, found) in [
        (r#"log::info!("[{supi}] hello");"#, true),
        ("log::warn!(\n    \"[{}] (hello\",\n    ue.suci\n);", true),
        (r#"log::error!("{ue}: {ue_id}", ue = log_ue(ue_id));"#, true),
        (r#"log::info!("[{ue}] hello", ue = log_ue(supi));"#, false),
        (r#"log::info!("{} {}", log_ue(&sm.supi), sm.supi);"#, true),
    ] {
        let calls = info_and_above(source);
        assert_eq!(calls.len(), 1);
        assert_eq!(names_the_subscriber(calls[0]), found, "{source}");
    }
    assert!(info_and_above(r#"log::debug!("{supi}");"#).is_empty());
}
