//! What the tests that read the source of the NFs share.

use std::path::Path;

/// The functions in the sources of the NFs in `src/bins`, outside tests: the file as
/// `amfd/main.rs`, the name of the function, and its lines.
pub fn functions_of_the_nfs() -> Vec<(String, String, String)> {
    let bins = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bins");
    let mut found = Vec::new();
    for nf in std::fs::read_dir(&bins).expect("bins/").flatten() {
        let src = nf.path().join("src");
        if src.is_dir() {
            let nf = nf.file_name().to_string_lossy().into_owned();
            let nf = nf.trim_start_matches("nextgcore-");
            found.extend(functions_under(&src, nf));
        }
    }
    found
}

/// The same for the directory `src`, whose files are named under `name`.
pub fn functions_under(src: &Path, name: &str) -> Vec<(String, String, String)> {
    let mut files = Vec::new();
    sources(src, &mut files);
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        let file = file.strip_prefix(src).expect("under it").to_string_lossy();
        for (function, body) in functions(&text) {
            found.push((format!("{name}/{file}"), function, body));
        }
    }
    found
}

/// The functions in `text` outside its test modules, each with its name.
pub fn functions(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    // The indentation at which a test module or function ends.
    let mut in_test: Option<usize> = None;
    let mut test_next = false;
    for line in text.lines() {
        let code = line.trim_start();
        let indent = line.len() - code.len();
        if let Some(end) = in_test {
            if indent == end && code.starts_with('}') {
                in_test = None;
            }
            continue;
        }
        if code.starts_with("//") {
            continue;
        }
        if code.starts_with("#[") {
            test_next |= code.starts_with("#[cfg(test)]") || code.contains("::test");
            continue;
        }
        if test_next {
            if code.ends_with('{') {
                in_test = Some(indent);
                test_next = false;
                continue;
            }
            // An item without a body, or the first line of a long signature.
            if code.ends_with(';') || code.ends_with(',') && !code.contains("fn ") {
                test_next = false;
            }
            continue;
        }
        let words: Vec<&str> = code.split_whitespace().collect();
        let at = words.iter().position(|w| *w == "fn");
        if let Some(name) = at.filter(|at| *at < 5).and_then(|at| words.get(at + 1)) {
            let name = name.split(['(', '<']).next().unwrap_or_default();
            found.push((name.to_string(), String::new()));
        }
        if let Some((_, body)) = found.last_mut() {
            body.push_str(code);
            body.push('\n');
        }
    }
    found
}

fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a directory").flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, found);
            }
        } else if name.ends_with(".rs") && !name.contains("test") {
            found.push(path);
        }
    }
}
