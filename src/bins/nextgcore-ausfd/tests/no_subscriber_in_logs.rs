//! #2656: at info level and above ausfd logs neither SUPI nor SUCI. The lines
//! name an authentication by its authCtxId; the identity is in debug lines.
//! This reads the sources, so it also holds for a line added later.

/// The `log::<level>!(...);` statements of `source` at info level and above,
/// without its unit tests.
fn info_and_above(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]\nmod tests").next().unwrap();
    let mut found = Vec::new();
    for level in ["log::info!(", "log::warn!(", "log::error!("] {
        for (at, _) in code.match_indices(level) {
            let end = code[at..].find(");").expect("the end of the statement");
            found.push(code[at..at + end].to_string());
        }
    }
    found
}

fn names_the_subscriber(line: &str) -> bool {
    ["supi", "suci", "identity"]
        .iter()
        .any(|w| line.contains(w))
}

#[test]
fn no_line_at_info_or_above_names_the_subscriber_2656() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut lines = 0;
    for file in std::fs::read_dir(src).unwrap() {
        let path = file.unwrap().path();
        for line in info_and_above(&std::fs::read_to_string(&path).unwrap()) {
            lines += 1;
            assert!(!names_the_subscriber(&line), "{}: {line}", path.display());
        }
    }
    assert!(lines > 50, "only {lines} log lines found");
}

#[test]
fn a_line_with_the_subscriber_is_found_2656() {
    for source in [
        r#"log::info!("[{supi}] hello");"#,
        "log::warn!(\n    \"[{}] hello\",\n    ausf_ue.suci\n);",
    ] {
        assert!(info_and_above(source)
            .iter()
            .any(|l| names_the_subscriber(l)));
    }
    assert!(info_and_above(r#"log::debug!("{supi}");"#).is_empty());
}
