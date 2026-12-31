//! The functions of one crate and which of them a call names, by its module.
//!
//! A module is the file that holds it, so an inline module counts to its file. Where a
//! call can name several functions (two builds of one, two types of one name), all of
//! them are its targets.

use super::{matching_brace, production};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A source file: its path, its production text and that text without literals.
pub struct Source {
    pub name: String,
    pub text: String,
    pub code: String,
}

/// A `use`: the path, and the name that it has here (`*` for a glob).
#[derive(Debug, Clone, PartialEq)]
struct Import {
    path: Vec<String>,
    name: String,
}

struct Function {
    file: usize,
    /// The type or trait whose `impl` or `trait` block holds it.
    of: Option<String>,
    name: String,
    body: String,
    calls: Vec<Call>,
}

/// `path::to::name(`, or `self.name(`.
#[derive(Debug, Clone, PartialEq)]
struct Call {
    path: Vec<String>,
    of_self: bool,
}

pub struct Crate {
    pub files: Vec<Source>,
    /// The files of the crate that no build without `test` has.
    pub test_files: Vec<String>,
    /// The files that no `mod` of the crate names.
    pub unknown_files: Vec<String>,
    lib: Option<usize>,
    children: Vec<BTreeMap<String, BTreeSet<usize>>>,
    parents: Vec<BTreeSet<usize>>,
    /// `main.rs`, `lib.rs`, or both, above each file.
    roots: Vec<BTreeSet<usize>>,
    imports: Vec<Vec<Import>>,
    functions: Vec<Function>,
    by_name: HashMap<String, Vec<usize>>,
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The places in `code` where the word `word` begins.
fn words<'a>(code: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    let b = code.as_bytes();
    code.match_indices(word)
        .map(|(at, _)| at)
        .filter(move |&at| {
            (at == 0 || !is_ident(b[at - 1]))
                && !b.get(at + word.len()).is_some_and(|c| is_ident(*c))
        })
}

fn ident_at(code: &str, at: usize) -> &str {
    let len = code[at..].bytes().take_while(|c| is_ident(*c)).count();
    &code[at..at + len]
}

/// A `mod name;`, with the inline modules around it and its `#[path]`.
struct Declared {
    inside: Vec<String>,
    name: String,
    path: Option<String>,
}

fn declared_modules(text: &str, code: &str) -> Vec<Declared> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut inline: Vec<(usize, usize, String)> = Vec::new();
    for at in words(code, "mod") {
        let rest = code[at + 3..].trim_start();
        let name = ident_at(rest, 0);
        let after = rest[name.len()..].trim_start();
        if !name.is_empty() && after.starts_with('{') {
            let open = code.len() - after.len();
            inline.push((open, matching_brace(b, open), name.to_string()));
        }
        if name.is_empty() || !after.starts_with(';') {
            continue;
        }
        // Its attributes are between the item before and the `mod`.
        let from = code[..at].rfind([';', '}', '{']).map_or(0, |k| k + 1);
        let path = code[from..at].find("#[path").map(|k| &text[from + k..at]);
        let path = path.and_then(|p| p.split('"').nth(1)).map(str::to_string);
        let around = inline
            .iter()
            .filter(|(from, to, _)| (*from..*to).contains(&at));
        out.push(Declared {
            inside: around.map(|b| b.2.clone()).collect(),
            name: name.to_string(),
            path,
        });
    }
    out
}

/// `a/b/../c.rs` as `a/c.rs`.
fn normal(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(part),
        }
    }
    out.join("/")
}

/// The files that `module` in `file` can mean.
fn module_files(file: &str, module: &Declared) -> Vec<String> {
    let (dir, own) = file.rsplit_once('/').unwrap_or(("", file));
    let mut below = match own {
        "main.rs" | "lib.rs" | "mod.rs" => dir.to_string(),
        _ => format!("{dir}/{}", own.trim_end_matches(".rs")),
    };
    for name in &module.inside {
        below = format!("{below}/{name}");
    }
    let name = &module.name;
    match &module.path {
        Some(path) if module.inside.is_empty() => vec![normal(&format!("{dir}/{path}"))],
        Some(path) => vec![normal(&format!("{below}/{path}"))],
        None => vec![
            format!("{below}/{name}.rs"),
            format!("{below}/{name}/mod.rs"),
        ],
    }
}

/// The paths of a `use` tree (without `use` and `;`).
fn use_tree(tree: &str, before: &[String], out: &mut Vec<Import>) {
    let tree = tree.trim();
    if let Some(open) = tree.find('{') {
        let mut path = before.to_vec();
        path.extend(segments(&tree[..open]));
        let inner = &tree[open + 1..tree.rfind('}').unwrap_or(tree.len())];
        let (mut depth, mut from) = (0, 0);
        for (k, c) in inner.char_indices().chain([(inner.len(), ',')]) {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                ',' if depth == 0 => {
                    use_tree(&inner[from..k], &path, out);
                    from = k + 1;
                }
                _ => {}
            }
        }
        return;
    }
    if tree.is_empty() {
        return;
    }
    let (of, alias) = match tree.split_once(" as ") {
        Some((of, alias)) => (of, Some(alias.trim().to_string())),
        None => (tree, None),
    };
    let mut path = before.to_vec();
    path.extend(segments(of));
    // `use a::b::{self}` is `use a::b`.
    if path.len() > 1 && path.last().is_some_and(|s| s == "self") {
        path.pop();
    }
    let Some(last) = path.last().cloned() else {
        return;
    };
    if last == "*" {
        path.pop();
    }
    let name = alias.unwrap_or(last);
    out.push(Import { path, name });
}

fn segments(path: &str) -> Vec<String> {
    path.split("::")
        .map(|s| s.trim().trim_start_matches("r#").to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn imports(code: &str) -> Vec<Import> {
    let mut out = Vec::new();
    for at in words(code, "use") {
        if let Some(end) = code[at..].find(';') {
            use_tree(&code[at + 3..at + end], &[], &mut out);
        }
    }
    out
}

/// The `impl` and `trait` blocks: where each is, and of what type.
fn blocks(code: &str) -> Vec<(usize, usize, String)> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    for word in ["impl", "trait"] {
        for at in words(code, word) {
            // At the start of an item, not `-> impl Trait`.
            let line = code[..at].rfind('\n').map_or(0, |k| k + 1);
            let before = code[line..at].trim();
            let is_item = before.is_empty()
                || before.ends_with(['}', ';', '{', ')', ']'])
                || matches!(before, "pub" | "unsafe" | "pub unsafe");
            if !is_item {
                continue;
            }
            let Some(open) = code[at..].find(['{', ';']).map(|k| at + k) else {
                continue;
            };
            if b[open] == b';' {
                continue;
            }
            let head = without_generics(&code[at + word.len()..open]);
            let head = head.split(" where ").next().unwrap_or("");
            let of = head.rsplit(" for ").next().unwrap_or(head);
            let of = of.split(':').next_back().filter(|_| word == "impl");
            let of = of.unwrap_or(head).trim();
            let of = ident_at(of.trim_start_matches(['&', ' ']), 0);
            out.push((open, matching_brace(b, open), of.to_string()));
        }
    }
    out
}

/// `text` without what is in `<…>`, `->` aside.
fn without_generics(text: &str) -> String {
    let (mut depth, mut last, mut out) = (0usize, ' ', String::new());
    for c in text.chars() {
        match c {
            '<' => depth += 1,
            '>' if last != '-' => depth = depth.saturating_sub(1),
            '\n' if depth == 0 => out.push(' '),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
        last = c;
    }
    out
}

/// The calls in a body. A method of another value than `self` is of a type that is not
/// known here, so it is none.
fn calls(code: &str) -> Vec<Call> {
    let b = code.as_bytes();
    let mut out: Vec<Call> = Vec::new();
    for (open, _) in code.match_indices('(') {
        let mut k = open;
        // `name::<T>(`
        if k > 0 && b[k - 1] == b'>' {
            let mut depth = 0;
            while k > 0 {
                k -= 1;
                match b[k] {
                    b'>' if k > 0 && b[k - 1] == b'-' => {}
                    b'>' => depth += 1,
                    b'<' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
            }
            if !code[..k].ends_with("::") {
                continue;
            }
            k -= 2;
        }
        let end = k;
        while k > 0 && (is_ident(b[k - 1]) || b[k - 1] == b':') {
            k -= 1;
        }
        let path = segments(&code[k..end]);
        if path.is_empty() || code[k..end].starts_with(':') {
            continue;
        }
        let before = code[..k].trim_end();
        let of_self = before.ends_with('.');
        let receiver = before.trim_end_matches('.').trim_end();
        let is_self = receiver.ends_with("self")
            && !receiver
                .as_bytes()
                .get(receiver.len().wrapping_sub(5))
                .is_some_and(|c| is_ident(*c) || *c == b'.');
        let is_definition = words(before, "fn")
            .last()
            .is_some_and(|at| at + 2 == before.len());
        if (of_self && !is_self) || is_definition {
            continue;
        }
        let call = Call { path, of_self };
        if !out.contains(&call) {
            out.push(call);
        }
    }
    out
}

impl Crate {
    /// The crate of `files`, as (path, text). Its roots are `src/main.rs` and `src/lib.rs`.
    pub fn new(files: &[(String, String)]) -> Self {
        let whole: Vec<(String, String)> = files
            .iter()
            .map(|(_, text)| {
                let text: String = text
                    .bytes()
                    .map(|c| if c.is_ascii() { c as char } else { '~' })
                    .collect();
                let code = super::code_only(&text);
                (text, code)
            })
            .collect();
        let built: Vec<(String, String)> = files.iter().map(|(_, text)| production(text)).collect();
        let at = |name: &str| files.iter().position(|(n, _)| n == name);
        let is_root = |k: &usize| {
            let name = &files[*k].0;
            name.ends_with("src/main.rs") || name.ends_with("src/lib.rs")
        };
        let roots: Vec<usize> = (0..files.len()).filter(is_root).collect();
        let tree = |texts: &[(String, String)], root: usize| {
            let mut edges = Vec::new();
            let (mut seen, mut next) = (BTreeSet::from([root]), vec![root]);
            while let Some(k) = next.pop() {
                for module in declared_modules(&texts[k].0, &texts[k].1) {
                    let of = module_files(&files[k].0, &module);
                    for child in of.iter().filter_map(|f| at(f)) {
                        edges.push((k, module.name.clone(), child));
                        if seen.insert(child) {
                            next.push(child);
                        }
                    }
                }
            }
            (seen, edges)
        };
        let n = files.len();
        let mut children = vec![BTreeMap::<String, BTreeSet<usize>>::new(); n];
        let mut parents = vec![BTreeSet::new(); n];
        let mut above = vec![BTreeSet::new(); n];
        let mut declared = BTreeSet::new();
        for &root in &roots {
            let (seen, edges) = tree(&built, root);
            for k in seen {
                above[k].insert(root);
            }
            for (from, name, to) in edges {
                children[from].entry(name).or_default().insert(to);
                parents[to].insert(from);
            }
            declared.extend(tree(&whole, root).0);
        }
        let named = |keep: &dyn Fn(usize) -> bool| -> Vec<String> {
            let kept = (0..n).filter(|k| keep(*k));
            kept.map(|k| files[k].0.clone()).collect()
        };
        let test_files = named(&|k| above[k].is_empty() && declared.contains(&k));
        let unknown_files = named(&|k| !declared.contains(&k));
        let sources: Vec<Source> = files
            .iter()
            .zip(built)
            .enumerate()
            .map(|(k, ((name, _), (text, code)))| {
                let is_built = !above[k].is_empty();
                let keep = |s: String| if is_built { s } else { String::new() };
                Source {
                    name: name.clone(),
                    text: keep(text),
                    code: keep(code),
                }
            })
            .collect();
        let functions: Vec<Function> = sources
            .iter()
            .enumerate()
            .flat_map(|(k, s)| functions(k, &s.code))
            .collect();
        let mut by_name = HashMap::<String, Vec<usize>>::new();
        for (k, f) in functions.iter().enumerate() {
            by_name.entry(f.name.clone()).or_default().push(k);
        }
        Self {
            test_files,
            unknown_files,
            lib: roots.into_iter().find(|k| files[*k].0.ends_with("lib.rs")),
            children,
            parents,
            roots: above,
            imports: sources.iter().map(|s| imports(&s.code)).collect(),
            functions,
            by_name,
            files: sources,
        }
    }

    /// The functions of this name for which `is` holds.
    fn named(&self, name: &str, is: impl Fn(&Function) -> bool) -> BTreeSet<usize> {
        let all = self.by_name.get(name).into_iter().flatten().copied();
        all.filter(|k| is(&self.functions[*k])).collect()
    }

    /// The modules that `path` means in `file`.
    fn modules(&self, file: usize, path: &[String], depth: usize) -> BTreeSet<usize> {
        let mut here = BTreeSet::from([file]);
        if depth == 0 {
            return BTreeSet::new();
        }
        for (k, name) in path.iter().enumerate() {
            let own = &self.files[file].name;
            let own = own.split("/src/").next().unwrap_or("").replace('-', "_");
            here = match name.as_str() {
                "crate" if k == 0 => self.roots[file].clone(),
                "self" => here,
                "super" => here.iter().flat_map(|m| self.parents[*m].clone()).collect(),
                name if k == 0 && name == own => self.lib.into_iter().collect(),
                name => {
                    let mut next = BTreeSet::new();
                    for &m in &here {
                        next.extend(self.children[m].get(name).into_iter().flatten());
                        for i in self.imports[m].iter().filter(|i| i.name == *name) {
                            next.extend(self.modules(m, &i.path, depth - 1));
                        }
                    }
                    next
                }
            };
        }
        here
    }

    /// The functions of no type that `path` means in `file`.
    fn free(&self, file: usize, path: &[String], depth: usize) -> BTreeSet<usize> {
        let mut out = BTreeSet::new();
        let Some((name, of)) = path.split_last().filter(|_| depth > 0) else {
            return out;
        };
        for m in self.modules(file, of, depth) {
            let here = self.named(name, |f| f.file == m && f.of.is_none());
            if !here.is_empty() {
                out.extend(here);
                continue;
            }
            let named: Vec<&Import> = self.imports[m].iter().filter(|i| i.name == *name).collect();
            for i in &named {
                out.extend(self.free(m, &i.path, depth - 1));
            }
            if named.is_empty() {
                for i in self.imports[m].iter().filter(|i| i.name == "*") {
                    let path = [i.path.as_slice(), std::slice::from_ref(name)].concat();
                    out.extend(self.free(m, &path, depth - 1));
                }
            }
        }
        out
    }

    /// The functions that a call in `file`, in a block of the type `of`, means.
    fn targets(&self, file: usize, of: Option<&str>, call: &Call) -> BTreeSet<usize> {
        let of_type = |of: &str, name: &str| self.named(name, |f| f.of.as_deref() == Some(of));
        let (name, before) = call.path.split_last().expect("a name");
        match before.last().map(String::as_str) {
            _ if call.of_self => of.map(|of| of_type(of, name)).unwrap_or_default(),
            Some("Self") => of.map(|of| of_type(of, name)).unwrap_or_default(),
            Some(of) if of.starts_with(|c: char| c.is_ascii_uppercase()) => of_type(of, name),
            _ => self.free(file, &call.path, 6),
        }
    }

    /// The functions whose body has one of `marks`, or that call such a function.
    pub fn reaching(&self, marks: &[&str]) -> HashSet<usize> {
        let has_mark = |f: &Function| marks.iter().any(|m| has_call(&f.body, m));
        let mut set: HashSet<usize> = (0..self.functions.len())
            .filter(|k| has_mark(&self.functions[*k]))
            .collect();
        let targets: Vec<Vec<BTreeSet<usize>>> = self
            .functions
            .iter()
            .map(|f| {
                let of = f.of.as_deref();
                let calls = f.calls.iter();
                calls.map(|c| self.targets(f.file, of, c)).collect()
            })
            .collect();
        loop {
            let more: Vec<usize> = (0..self.functions.len())
                .filter(|k| !set.contains(k) && targets[*k].iter().any(|t| all_in(t, &set)))
                .collect();
            if more.is_empty() {
                return set;
            }
            set.extend(more);
        }
    }

    /// Whether `code`, at the offset `at` of `file`, calls a function in `set`.
    pub fn reaches(&self, file: usize, at: usize, code: &str, set: &HashSet<usize>) -> bool {
        let of = block_of(&blocks(&self.files[file].code), at);
        let calls = calls(code);
        let mut targets = calls.iter().map(|c| self.targets(file, of.as_deref(), c));
        targets.any(|t| all_in(&t, set))
    }
}

/// Whether a call with these targets goes to a function in `set`, whichever it is.
fn all_in(targets: &BTreeSet<usize>, set: &HashSet<usize>) -> bool {
    !targets.is_empty() && targets.iter().all(|t| set.contains(t))
}

/// Whether `code` has `mark`, not as the end of a longer name.
pub fn has_call(code: &str, mark: &str) -> bool {
    let b = code.as_bytes();
    code.match_indices(mark)
        .any(|(at, _)| at == 0 || !is_ident(b[at - 1]))
}

fn block_of(blocks: &[(usize, usize, String)], at: usize) -> Option<String> {
    let around = blocks
        .iter()
        .filter(|(from, to, _)| (*from..*to).contains(&at));
    around.max_by_key(|(from, ..)| *from).map(|b| b.2.clone())
}

fn functions(file: usize, code: &str) -> Vec<Function> {
    let b = code.as_bytes();
    let blocks = blocks(code);
    let mut out = Vec::new();
    for at in words(code, "fn") {
        let name = ident_at(
            code,
            at + 2 + (code[at + 2..].len() - code[at + 2..].trim_start().len()),
        );
        let Some(open) = code[at..].find(['{', ';']).map(|k| at + k) else {
            continue;
        };
        if name.is_empty() || b[open] == b';' {
            continue;
        }
        let body = &code[open..matching_brace(b, open)];
        out.push(Function {
            file,
            of: block_of(&blocks, at),
            name: name.to_string(),
            body: body.to_string(),
            calls: calls(body),
        });
    }
    out
}
