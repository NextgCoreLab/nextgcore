//! Every route that modifies or removes a subscription checks its caller through
//! `nextgcore_sbi::owner_binding` (#1865).
//!
//! #1809 bound nrfd's subscriptions to the consumer that created them; every
//! other NF let any caller that learned a subscription ID modify or cancel it.
//! #1865 lifted the check into `owner_binding` and adopted it in each NF. This
//! test reads every daemon's production sources and judges each **route arm**,
//! not each crate (R32 on #1936 M2: a crate-wide check let an unchecked route
//! into a crate that used the helper elsewhere):
//!
//! - a route arm is a `match` arm whose pattern names a `PATCH`, `PUT` or
//!   `DELETE` method literal;
//! - it is a subscription route when its pattern, or the pattern of the arm it
//!   is nested in, has a string literal naming `subscription` (any spelling:
//!   `subscriptions`, `sdm-subscriptions`, `events-subscription`);
//! - such an arm must reach an owner check: its own body, or a function it calls
//!   (transitively, within the crate, found by its module), names `owner_binding::refuse_non_owner`,
//!   `owner_binding::non_owner_refusal` or a crate's own named check
//!   ([`OWN_CHECKS`]);
//! - otherwise it must be on [`ALLOWED`] with its reason, and an allowlist entry
//!   that matches nothing fails the test.
//!
//! In a [`FULL_COVERAGE_CRATES`] crate (#1992) every manage arm is judged,
//! whatever resource it names.
//!
//! Test code is removed by brace matching (every `#[cfg(test)]` item, wherever
//! it sits in the file), so a route placed after a test module is still judged. A
//! file that only a `#[cfg(test)]` module names is test code too.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[path = "subscription_owner_guard/calls.rs"]
mod calls;
use calls::{has_call, Crate};

/// Owner checks that are not `owner_binding`, per crate, with why.
/// Crates where EVERY PATCH/PUT/DELETE route arm must reach an owner check,
/// not only subscription-named ones (#1992, R32 on #1988): their policy
/// associations, contexts and app sessions are bound to their creator too.
const FULL_COVERAGE_CRATES: &[&str] = &["nextgcore-pcfd"];

const OWN_CHECKS: &[(&str, &str, &str)] = &[
    (
        "nextgcore-nrfd",
        "bind_subscription(",
        "#1809: RegistrantIdentity::bind_subscription (PR #1831), which also refuses \
         identities that disagree with INVALID_CLIENT (TS 29.510 Table 6.1.7.3-1)",
    ),
    (
        "nextgcore-nefd",
        "authenticated_client_id(",
        "#110: northbound AF subscriptions are bound to the authenticated SCS/AS; the AF \
         is not an NF with an NF Instance ID",
    ),
];

/// Subscription route arms that carry no owner check, as (crate, a substring of
/// the arm or its `file:line`, reason). Each must match at least one arm.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "nextgcore-bsfd",
        "/metrics.rs:",
        "a metric label table, not a route",
    ),
    (
        "nextgcore-pcfd",
        "/metrics.rs:",
        "a metric label table, not a route (judged under FULL_COVERAGE_CRATES, #1992)",
    ),
    (
        "nextgcore-nssfd",
        "/metrics.rs:",
        "a metric label table, not a route",
    ),
    (
        "nextgcore-udmd",
        "/metrics.rs:",
        "a metric label table, not a route",
    ),
    (
        "nextgcore-udmd",
        r#"Some(&["DELETE", "PATCH"])"#,
        "the Allow-header table for sdm-subscriptions, not a route",
    ),
    (
        "nextgcore-pcfd",
        r#"send_method_not_allowed_with_allow(method, uri, &["GET", "PUT", "DELETE"])"#,
        "answers 405 for an unsupported method and changes nothing",
    ),
    (
        "nextgcore-udrd",
        r#"Some("authentication-subscription")"#,
        "subscriber authentication data, not an event subscription; the UDM's only, by its \
         resource scope (#1811) and the NF type, checked before the routing (`scope_owner`)",
    ),
    (
        "nextgcore-udrd",
        r#"("authentication-subscription", "PUT")"#,
        "subscriber authentication data, not an event subscription; the UDM's only, by its \
         resource scope (#1811) and the NF type, checked before the routing (`scope_owner`)",
    ),
    (
        "nextgcore-udrd",
        r#"("authentication-subscription", "PATCH")"#,
        "subscriber authentication data, not an event subscription; the UDM's only, by its \
         resource scope (#1811) and the NF type, checked before the routing (`scope_owner`)",
    ),
];

// ---------------------------------------------------------------- source model

/// `text` with every comment, string and char literal's CONTENT blanked to
/// spaces (delimiters kept), so braces and keywords can be matched on code
/// only. Same length and line structure as `text`.
fn code_only(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in out.iter_mut().take(to).skip(from) {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
                blank(&mut out, i, end);
                i = end;
            }
            b'r' if (b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#'))
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                let close = format!("\"{}", "#".repeat(hashes));
                let end = text[j + 1..]
                    .find(&close)
                    .map_or(b.len(), |n| j + 1 + n + close.len());
                blank(&mut out, j + 1, end.saturating_sub(close.len()));
                i = end;
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    if b[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                blank(&mut out, i + 1, j.min(b.len()));
                i = j + 1;
            }
            b'\'' => {
                // A char literal ('x', '\n', '{'), not a lifetime ('a).
                let lit_end = if b.get(i + 1) == Some(&b'\\') {
                    text[i + 2..].find('\'').map(|n| i + 2 + n)
                } else if b.get(i + 2) == Some(&b'\'') {
                    Some(i + 2)
                } else {
                    None
                };
                match lit_end {
                    Some(end) => {
                        blank(&mut out, i + 1, end);
                        i = end + 1;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The index just past the `}` matching the `{` at `open` in `code`.
fn matching_brace(code: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, &c) in code.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// `text` with every `#[cfg(test)]` item removed, wherever it sits (an item is
/// everything up to its matching `}` or its `;`), as (original, code-only)
/// strings of equal length, so literals can still be read from the first.
fn production(text: &str) -> (String, String) {
    // Non-ASCII bytes (only ever in comments and literals) become `~`, so byte
    // offsets and char offsets agree everywhere below.
    let ascii: String = text
        .bytes()
        .map(|c| if c.is_ascii() { c as char } else { '~' })
        .collect();
    let text = ascii.as_str();
    let code = code_only(text);
    let cb = code.as_bytes();
    let mut keep = vec![true; cb.len()];
    let mut from = 0;
    while let Some(n) = code[from..].find("#[cfg(test)]") {
        let start = from + n;
        let mut k = start + "#[cfg(test)]".len();
        while k < cb.len() && cb[k] != b'{' && cb[k] != b';' {
            k += 1;
        }
        let end = if k < cb.len() && cb[k] == b'{' {
            matching_brace(cb, k)
        } else {
            (k + 1).min(cb.len())
        };
        for flag in keep.iter_mut().take(end).skip(start) {
            *flag = false;
        }
        from = end;
    }
    let pick = |s: &str| -> String {
        s.bytes()
            .zip(&keep)
            .map(|(c, &k)| if k || c == b'\n' { c } else { b' ' })
            .map(char::from)
            .collect()
    };
    (pick(text), pick(&code))
}

/// The owner checks, matched with their call parenthesis (#1992) so a
/// differently named function such as `refuse_non_owner_off(` is not mistaken
/// for one.
const CHECKS: &[&str] = &[
    "owner_binding::refuse_non_owner(",
    "owner_binding::refuse_non_owner_with(",
    "owner_binding::non_owner_refusal(",
    "owner_binding::non_owner_refusal_with(",
];

/// A subscription route arm: its line, its pattern with the enclosing arm's,
/// and its body.
#[derive(Debug)]
struct Arm {
    line: usize,
    /// Where its body begins.
    at: usize,
    context: String,
    body: String,
    body_code: String,
}

/// Whether a string literal in `pattern_text` names a subscription resource.
fn names_subscription(pattern_text: &str) -> bool {
    pattern_text
        .split('"')
        .skip(1)
        .step_by(2)
        .any(|lit| lit.to_ascii_lowercase().contains("subscription"))
}

const METHODS: &[&str] = &["\"PATCH\"", "\"PUT\"", "\"DELETE\""];

/// Every PATCH/PUT/DELETE match arm on a subscription resource in one file.
fn subscription_arms(text: &str, code: &str) -> Vec<Arm> {
    manage_arms(text, code, false)
}

/// Every PATCH/PUT/DELETE match arm in one file: on a subscription resource
/// only, or on any resource when `full` ([`FULL_COVERAGE_CRATES`]).
fn manage_arms(text: &str, code: &str, full: bool) -> Vec<Arm> {
    let lines: Vec<&str> = text.lines().collect();
    let code_lines: Vec<&str> = code.lines().collect();
    let indent = |s: &str| s.len() - s.trim_start().len();
    let mut offsets = Vec::with_capacity(lines.len());
    let mut off = 0;
    for l in text.split_inclusive('\n') {
        offsets.push(off);
        off += l.len();
    }
    let cb = code.as_bytes();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !METHODS.iter().any(|m| line.contains(m)) || code_lines[i].trim().is_empty() {
            continue;
        }
        // The arm's pattern runs to its `=>`, on this line or up to 3 more.
        let mut pattern = String::new();
        let mut arrow = None;
        for (j, l) in lines.iter().enumerate().skip(i).take(4) {
            if let Some(k) = code_lines[j].find("=>") {
                pattern.push_str(&l[..k]);
                arrow = Some(offsets[j] + k + 2);
                break;
            }
            pattern.push_str(l);
            pattern.push('\n');
        }
        let Some(arrow) = arrow else { continue };
        // A method literal used as a value (a request builder, a header) is
        // not a pattern.
        if !METHODS.iter().any(|m| pattern.contains(m)) {
            continue;
        }
        // The pattern of the arm this one is nested in.
        let my_indent = indent(line);
        let enclosing = (0..i)
            .rev()
            .find(|&j| {
                let c = code_lines[j].trim_end();
                indent(lines[j]) < my_indent
                    && c.contains("=>")
                    && (c.contains("=> match") || c.ends_with('{'))
            })
            .map(|j| lines[j].to_string())
            .unwrap_or_default();
        let context = format!("{enclosing}\n{pattern}");
        if !full && !names_subscription(&context) {
            continue;
        }
        // The arm's body: a block, or the expression up to the arm's `,`.
        let mut k = arrow;
        while k < cb.len() && cb[k].is_ascii_whitespace() {
            k += 1;
        }
        let end = if cb.get(k) == Some(&b'{') {
            matching_brace(cb, k)
        } else {
            let mut depth = 0i32;
            let mut e = k;
            while e < cb.len() {
                match cb[e] {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    b',' if depth == 0 => break,
                    _ => {}
                }
                e += 1;
            }
            e
        };
        out.push(Arm {
            line: i + 1,
            at: k,
            context,
            body: text[k..end].to_string(),
            body_code: code[k..end].to_string(),
        });
    }
    out
}

/// The unchecked subscription arms in one crate, as (`file:line`, arm).
fn unchecked(files: &[(String, String)], own: &[&str]) -> Vec<(String, String)> {
    unchecked_in(files, own, false)
}

/// [`unchecked`], judging every manage arm when `full`.
fn unchecked_in(files: &[(String, String)], own: &[&str], full: bool) -> Vec<(String, String)> {
    let krate = Crate::new(files);
    let marks = [CHECKS, own].concat();
    let checking = krate.reaching(&marks);
    let mut out = Vec::new();
    for (k, file) in krate.files.iter().enumerate() {
        let name = &file.name;
        for arm in manage_arms(&file.text, &file.code, full) {
            let ok = marks.iter().any(|m| has_call(&arm.body_code, m))
                || krate.reaches(k, arm.at, &arm.body_code, &checking);
            if !ok {
                out.push((
                    format!("{name}:{}", arm.line),
                    format!("{} => {}", arm.context.trim(), arm.body.trim()),
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- the tests

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

fn one(src: &str) -> Vec<(String, String)> {
    unchecked(&[("x/src/main.rs".to_string(), src.to_string())], &[])
}

/// REVERT-VERIFIED (R32 on #1936 M2): each of R32's evasions of the old
/// crate-wide guard is caught: (a) an unchecked DELETE beside checked ones,
/// (b) a singular `events-subscription` resource, (c) a PATCH-only route, (d)
/// a route placed after the file's first test module; the checked forms
/// (direct, through a wrapper, under a nested method match) pass.
#[test]
fn the_detector_judges_every_subscription_route_arm() {
    let checked = r#"
        fn del(r: &R) -> S { if let Some(x) = owner_binding::refuse_non_owner(o, r, "D") { return x; } ok() }
        fn wrapped(r: &R) -> S { del(r) }
        fn route(m: &str, r: &R) -> S {
            match (svc, res, m) {
                ("evts", "subscriptions", "DELETE") => del(r),
                ("evts", "subscriptions", "PATCH") => { wrapped(r) }
                (_, "contexts", "DELETE") => gone(),
                _ => nf(),
            }
        }
        fn nested(m: &str, r: &R) -> S {
            match parts {
                ["x", "v1", "subscriptions", id] => match m {
                    "PUT" => wrapped(r),
                    "DELETE" => del(r),
                    _ => nf(),
                },
                _ => nf(),
            }
        }
    "#;
    assert!(one(checked).is_empty(), "{:?}", one(checked));

    // (a) one unchecked arm in a file that checks elsewhere.
    let a = format!(
        "{checked}\nfn more(m: &str) -> S {{ match (m, x) {{ (\"DELETE\", Some(\"subscriptions\")) => S::with_status(204), _ => nf() }} }}"
    );
    assert_eq!(one(&a).len(), 1, "{:?}", one(&a));
    // (b) the singular spelling.
    let b = r#"fn r(m: &str) -> S { match (res, m) { ("events-subscription", "DELETE") => drop_it(), _ => nf() } }"#;
    assert_eq!(one(b).len(), 1, "{:?}", one(b));
    // (c) PATCH only, no DELETE anywhere.
    let c = r#"
        fn r(m: &str) -> S {
            match p {
                ["h", "subscriptions", id] => match m {
                    "PATCH" => edit(id),
                    _ => nf(),
                },
                _ => nf(),
            }
        }
    "#;
    assert_eq!(one(c).len(), 1, "{:?}", one(c));
    // (d) after a test module.
    let d = r#"
        #[cfg(test)]
        mod tests { fn t() { let _ = "subscriptions"; } }
        fn r(m: &str) -> S { match (res, m) { ("subscriptions", "DELETE") => drop_it(), _ => nf() } }
    "#;
    assert_eq!(one(d).len(), 1, "{:?}", one(d));
    // A route only in test code is not production.
    let t = r#"
        #[cfg(test)]
        mod tests { fn r(m: &str) -> S { match (res, m) { ("subscriptions", "DELETE") => drop_it(), _ => nf() } } }
    "#;
    assert!(one(t).is_empty(), "{:?}", one(t));
    // Braces and arrows in strings and comments do not confuse it.
    let s = r#"
        // ("subscriptions", "DELETE") => nope(),
        fn r(m: &str) -> S { let _ = "{ => }"; match (res, m) { ("subscriptions", "DELETE") => del(r), _ => nf() } }
        fn del(r: &R) -> S { owner_binding::refuse_non_owner(o, r, "x").unwrap_or_else(ok) }
    "#;
    assert!(one(s).is_empty(), "{:?}", one(s));
}

/// #1992: in a [`FULL_COVERAGE_CRATES`] crate a manage route on any resource
/// must check its caller; elsewhere only subscription routes are judged.
/// REVERT-VERIFIED: with `full` ignored in `manage_arms`, the listed crate's
/// unchecked context DELETE is not caught.
#[test]
fn a_full_coverage_crate_judges_every_manage_route_1992() {
    let src = r#"
        fn r(m: &str) -> S {
            match (res, m) {
                ("policies", "DELETE") => drop_it(),
                ("subscriptions", "DELETE") => del(),
                _ => nf(),
            }
        }
        fn del() -> S { owner_binding::refuse_non_owner(o, r, "x").unwrap_or_else(ok) }
    "#;
    let files = [("x/src/main.rs".to_string(), src.to_string())];
    assert_eq!(unchecked_in(&files, &[], true).len(), 1, "listed crate");
    assert!(
        unchecked_in(&files, &[], false).is_empty(),
        "unlisted crate"
    );
}

/// The unchecked arms of a crate of these files of its `src`.
fn of_files(files: &[(&str, &str)]) -> Vec<String> {
    let files: Vec<(String, String)> = files
        .iter()
        .map(|(name, text)| (format!("x/src/{name}"), text.to_string()))
        .collect();
    unchecked(&files, &[])
        .into_iter()
        .map(|(at, _)| at)
        .collect()
}

const CHECKING: &str =
    r#"pub fn read(r: &R) -> S { owner_binding::refuse_non_owner(o, r, "x").unwrap_or_else(ok) }"#;

/// A function of the same name in another module, or a method of another type, is not the
/// check that the route has.
#[test]
fn a_call_is_found_by_its_module_and_not_by_its_name() {
    let arm = |uses: &str, call: &str| {
        format!(
            r#"{uses} fn r(m: &str) -> S {{ match (res, m) {{ ("subscriptions", "DELETE") => {call}, _ => nf() }} }}"#
        )
    };
    let checked = |uses: &str, call: &str| {
        let main = arm(&format!("mod good; mod bad; {uses}"), call);
        let bad = "pub fn read(r: &R) -> S { ok() } pub fn drop_it() -> S { ok() }";
        of_files(&[("main.rs", &main), ("good.rs", CHECKING), ("bad.rs", bad)]).is_empty()
    };
    for (uses, call, is_checked) in [
        ("", "good::read(r)", true),
        ("", "bad::read(r)", false),
        ("", "crate::good::read(r)", true),
        ("", "crate::bad::read(r)", false),
        ("", "good::read::<Vec<u8>>(r)", true),
        ("", "read(r)", false),
        ("", "lock.read()", false),
        ("", "std::fs::read(r)", false),
        ("use good::read;", "read(r)", true),
        ("use bad::read;", "read(r)", false),
        ("use good::*;", "read(r)", true),
        ("use {bad::drop_it, good::{self as g, read as del}};", "del(r)", true),
        ("use {bad::drop_it, good::{self as g}};", "g::read(r)", true),
        ("use {bad::drop_it, good::{self as g}};", "drop_it()", false),
        ("fn read(r: &R) -> S { ok() }", "read(r)", false),
        ("fn go(r: &R) -> S { good::read(r) }", "go(r)", true),
        ("fn go(r: &R) -> S { bad::read(r) }", "go(r)", false),
        ("struct A; impl A { fn go(r: &R) -> S { good::read(r) } }", "A::go(r)", true),
        ("struct A; impl A { fn go(r: &R) -> S { good::read(r) } }", "B::go(r)", false),
        ("struct A; impl A { fn go(r: &R) -> S { good::read(r) } }", "go(r)", false),
        // A definition is no call.
        ("use good::read;", "{ impl A { fn read(r: &R) {} } ok() }", false),
        // Two builds of one function: both have to check.
        (
            "#[cfg(a)] fn go(r: &R) -> S { good::read(r) } #[cfg(not(a))] fn go(r: &R) -> S { ok() }",
            "go(r)",
            false,
        ),
        // The name of a check in a literal or a longer name is no check.
        ("", r#"{ log("owner_binding::refuse_non_owner("); ok() }"#, false),
        ("", "not_owner_binding::refuse_non_owner(o, r, x)", false),
    ] {
        assert_eq!(checked(uses, call), is_checked, "{uses} {call}");
    }

    // A route in a method of a type.
    for (call, is_checked) in [
        ("self.go(r)", true),
        ("Self::go(r)", true),
        ("self.other.go(r)", false),
        ("myself.go(r)", false),
        ("self.stay(r)", false),
    ] {
        let route = arm("", call);
        let main = format!(
            "mod good; impl<T: Into<S>> fmt::Display for A<T> where T: X {{ fn go(&self, r: &R) -> S \
             {{ good::read(r) }} {route} }} impl B {{ fn stay(&self, r: &R) -> S {{ good::read(r) }} }}"
        );
        let found = of_files(&[("main.rs", &main), ("good.rs", CHECKING)]);
        assert_eq!(found.is_empty(), is_checked, "{call}: {found:?}");
    }
}

/// What only tests build neither has routes nor gives a check, in any place of the tree.
#[test]
fn a_file_of_tests_is_not_judged() {
    let route = r#"fn r(m: &str) -> S { match (res, m) { ("subscriptions", "DELETE") => del(r), _ => nf() } }"#;
    // The file of a test module, by its place and by its path, and one below it.
    let main = r#"mod a; #[cfg(test)] mod tests; #[cfg(test)] #[path = "of_a.rs"] mod others; #[cfg(test)] mod t { mod u; #[path = "w.rs"] mod v; }"#;
    let files = [
        ("main.rs", main),
        ("a.rs", "mod b;"),
        ("a/b.rs", ""),
        ("tests.rs", "mod more;"),
        ("tests/more.rs", route),
        ("of_a.rs", route),
        ("t/u.rs", route),
        ("t/w.rs", route),
    ];
    assert_eq!(of_files(&files), [""; 0]);
    let at = |name: &str| format!("x/src/{name}:1");
    let as_built = [&files[..2], &[("a/b.rs", route)], &files[3..]].concat();
    assert_eq!(of_files(&as_built), [at("a/b.rs")]);
    let built_tests = main.replace("#[cfg(test)]", "");
    let as_built = [&[("main.rs", built_tests.as_str())], &files[1..]].concat();
    let tests = ["tests/more.rs", "of_a.rs", "t/u.rs", "t/w.rs"];
    assert_eq!(of_files(&as_built), tests.map(at));

    // A check that only a test has.
    let routed = format!("#[cfg(test)] mod tests; use tests::del; {route}");
    let check = CHECKING.replace("read", "del");
    let files = [("main.rs", routed.as_str()), ("tests.rs", check.as_str())];
    assert_eq!(of_files(&files), [at("main.rs")]);

    // A file that no module names is reported, not passed over.
    let files = [("main.rs", "mod a;"), ("a.rs", ""), ("b.rs", route)];
    let files = files.map(|(name, text)| (format!("x/src/{name}"), text.to_string()));
    let read = Crate::new(&files);
    assert_eq!(read.unknown_files, ["x/src/b.rs"]);
    assert_eq!(read.test_files, [""; 0]);
}

#[test]
fn every_subscription_route_checks_its_caller() {
    let bins = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bins");
    let mut crates: Vec<PathBuf> = fs::read_dir(&bins)
        .expect("src/bins")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .collect();
    crates.sort();

    let mut problems = Vec::new();
    let mut allowed_hits: HashMap<usize, usize> = HashMap::new();
    let mut judged = HashSet::new();
    for krate in &crates {
        let name = krate.file_name().unwrap().to_string_lossy().to_string();
        let mut paths = Vec::new();
        rust_files(&krate.join("src"), &mut paths);
        paths.sort();
        let files: Vec<(String, String)> = paths
            .iter()
            .map(|p| {
                (
                    p.strip_prefix(&bins).unwrap().display().to_string(),
                    fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
                )
            })
            .collect();
        let read = Crate::new(&files);
        let has_arm = |s: &calls::Source| !subscription_arms(&s.text, &s.code).is_empty();
        if read.files.iter().any(has_arm) {
            judged.insert(name.clone());
        }
        for file in &read.unknown_files {
            problems.push(format!("{file}: no module names it, so it is not judged"));
        }
        let own: Vec<&str> = OWN_CHECKS
            .iter()
            .filter(|(c, _, _)| *c == name)
            .map(|(_, m, _)| *m)
            .collect();
        let full = FULL_COVERAGE_CRATES.contains(&name.as_str());
        for (at, arm) in unchecked_in(&files, &own, full) {
            let seen = format!("{at} {arm}");
            match ALLOWED
                .iter()
                .position(|(c, needle, _)| *c == name && seen.contains(needle))
            {
                Some(k) => *allowed_hits.entry(k).or_default() += 1,
                None => problems.push(format!("{at}: unchecked manage route: {arm}")),
            }
        }
    }
    for (k, (c, needle, _)) in ALLOWED.iter().enumerate() {
        if !allowed_hits.contains_key(&k) {
            problems.push(format!(
                "ALLOWED ({c}, {needle:?}) matches no route; drop it"
            ));
        }
    }
    // The detector must keep seeing the converted NFs, or it has gone blind
    // and every route passes vacuously.
    for expected in [
        "amfd", "udmd", "smfd", "pcfd", "bsfd", "nwdafd", "tsctsf", "mbsmfd", "nsacfd", "eesd",
        "udrd", "ucmfd", "dccfd", "nssfd", "nrfd",
    ] {
        let expected = format!("nextgcore-{expected}");
        assert!(
            judged.contains(&expected),
            "the detector no longer sees {expected}'s subscription routes: {judged:?}"
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
