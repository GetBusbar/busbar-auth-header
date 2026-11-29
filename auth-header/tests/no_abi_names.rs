// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that plugin source files do not reference raw `busbar_plugin_sdk` wire modules or types directly.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Star,
    Other,
}

/// A local name and the path it stands for.
type Binding = (String, Vec<String>);

/// What the `use` and `extern crate` items of a file declare, as written.
struct Imports {
    bindings: Vec<Binding>,
    globs: Vec<(usize, Vec<String>)>,
    /// Per token: whether a word there is the first segment of its path.
    heads: Vec<bool>,
}

/// Every wire path `src` names, directly or through the names its imports bind. Bindings hold for the
/// whole file, whichever module or function declares them.
fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let imports = imports(&toks);
    let bound = resolve(&imports.bindings);
    let mut found = Vec::new();
    for (i, (_, tok)) in toks.iter().enumerate() {
        let Tok::Word(word) = tok else { continue };
        if toks.get(i + 1).is_none_or(|t| t.1 != Tok::Path) {
            continue;
        }
        if word == ROOT {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        } else if imports.heads[i] {
            for mut full in expand(&bound, word, &[]) {
                walk_tree(&toks, i + 2, &mut full, &mut found);
            }
        }
    }
    for (line, path) in &imports.globs {
        let Some((first, rest)) = path.split_first() else {
            continue;
        };
        for full in expand(&bound, first, rest) {
            if holds_banned(&full[1..]) {
                found.push((*line, format!("{}::*", full.join("::"))));
            }
        }
    }
    found.sort();
    found
}

fn imports(toks: &[(usize, Tok)]) -> Imports {
    let word = |at: usize, want: &str| matches!(toks.get(at), Some((_, Tok::Word(w))) if w == want);
    let path = |at: usize| toks.get(at).is_some_and(|t| t.1 == Tok::Path);
    let mut out = Imports {
        bindings: Vec::new(),
        globs: Vec::new(),
        // A path starts at a word no `::` precedes, or right after a leading `self::`.
        heads: (0..toks.len())
            .map(|i| {
                i == 0
                    || !path(i - 1)
                    || (i >= 2 && word(i - 2, "self") && (i == 2 || !path(i - 3)))
            })
            .collect(),
    };
    for i in 0..toks.len() {
        if word(i, "use") {
            use_tree(toks, i + 1, &mut Vec::new(), &mut out);
        } else if word(i, "extern") && word(i + 1, "crate") {
            use_tree(toks, i + 2, &mut Vec::new(), &mut out);
        }
    }
    out
}

/// Records the bindings and globs of the `use` tree at `at`; returns the index after it.
fn use_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    out: &mut Imports,
) -> usize {
    match toks.get(at) {
        Some((_, Tok::Path)) => use_tree(toks, at + 1, prefix, out),
        Some((_, Tok::Word(seg))) => {
            if !prefix.is_empty() {
                out.heads[at] = false;
            }
            // `self` names the module its prefix already names.
            let named = seg != "self";
            if named {
                prefix.push(seg.clone());
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                use_tree(toks, at + 2, prefix, out)
            } else {
                let alias = alias(toks, at);
                if let Some(name) = alias.or(prefix.last()) {
                    out.bindings.push((name.clone(), prefix.clone()));
                }
                leaf_end(toks, at)
            };
            if named {
                prefix.pop();
            }
            end
        }
        Some((line, Tok::Star)) => {
            out.globs.push((*line, prefix.clone()));
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => i = use_tree(toks, i, prefix, out).max(i + 1),
                }
            }
            i
        }
        _ => at,
    }
}

/// The name `as` gives the path segment at `at`.
fn alias(toks: &[(usize, Tok)], at: usize) -> Option<&String> {
    match (toks.get(at + 1), toks.get(at + 2)) {
        (Some((_, Tok::Word(kw))), Some((_, Tok::Word(name)))) if kw == "as" => Some(name),
        _ => None,
    }
}

/// The index after the last path segment at `at` and its `as` name, if it has one.
fn leaf_end(toks: &[(usize, Tok)], at: usize) -> usize {
    at + if alias(toks, at).is_some() { 3 } else { 1 }
}

/// The names that stand for the SDK root or one of its modules, chained imports followed to the end. A
/// deeper name is left out: `banned` judges at most two segments under the root, so nothing under it can match.
fn resolve(imported: &[Binding]) -> Vec<Binding> {
    let mut bound = vec![(ROOT.to_owned(), vec![ROOT.to_owned()])];
    loop {
        let mut fresh: Vec<Binding> = Vec::new();
        for (name, path) in imported {
            let Some((first, rest)) = path.split_first() else {
                continue;
            };
            for full in expand(&bound, first, rest) {
                let binding = (name.clone(), full);
                if binding.1.len() <= 2 && !bound.contains(&binding) && !fresh.contains(&binding) {
                    fresh.push(binding);
                }
            }
        }
        if fresh.is_empty() {
            return bound;
        }
        bound.append(&mut fresh);
    }
}

/// The SDK paths `first::rest` may name.
fn expand(bound: &[Binding], first: &str, rest: &[String]) -> Vec<Vec<String>> {
    bound
        .iter()
        .filter(|(name, _)| name == first)
        .map(|(_, full)| [full.as_slice(), rest].concat())
        .collect()
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, found)
            } else {
                leaf_end(toks, at)
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

/// Whether a glob of this SDK module would bind a banned name.
fn holds_banned(module: &[String]) -> bool {
    match module {
        [] => true,
        [name] => PAIRS.iter().any(|(parent, _)| parent == name),
        _ => false,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Star)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") {
                    // A raw string only when the hashes are followed by its opening quote.
                    let mut look = chars.clone();
                    let mut hashes = 0;
                    while look.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if look.next_if_eq(&'"').is_some() {
                        chars = look;
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    // A raw identifier (`r#type`) is its name without the `r#`.
                    if word == "r"
                        && hashes == 1
                        && look.peek().is_some_and(|c| c.is_alphabetic() || *c == '_')
                    {
                        chars.next();
                        word.clear();
                        while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                            word.push(c);
                        }
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            (c, _, _) if !c.is_whitespace() => out.push((line, Tok::Other)),
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                if chars.next() == Some('\n') {
                    *line += 1;
                }
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn a_continued_string_counts_its_physical_newline() {
    let src = r#"let s = "first \
        second";
use busbar_plugin_sdk::records;"#;
    assert_eq!(scan(src), [(3, "busbar_plugin_sdk::records".to_owned())]);
}

#[test]
fn raw_identifiers_do_not_open_a_raw_string() {
    let after = "fn r#type() {}\nuse busbar_plugin_sdk::records;\n";
    assert_eq!(scan(after), [(2, "busbar_plugin_sdk::records".to_owned())]);
    let raw_segment = "use busbar_plugin_sdk::r#records;";
    assert_eq!(
        scan(raw_segment),
        [(1, "busbar_plugin_sdk::records".to_owned())]
    );
    assert!(scan(r##"let s = r#"busbar_plugin_sdk::records"#;"##).is_empty());
    assert!(scan(r#"let s = br"busbar_plugin_sdk::records";"#).is_empty());
}

#[test]
fn imported_names_are_followed_to_the_wire_path() {
    for (src, path) in [
        ("use busbar_plugin_sdk as sdk; use sdk::records;", "records"),
        (
            "use busbar_plugin_sdk::auth; fn f() { let _ = auth::tag::X; }",
            "auth::tag",
        ),
        (
            "use busbar_plugin_sdk::{auth as a}; use a::tag;",
            "auth::tag",
        ),
        (
            "use busbar_plugin_sdk::{self as sdk}; use sdk::Call;",
            "Call",
        ),
        (
            "use busbar_plugin_sdk::host::{self}; type H = host::Host;",
            "host::Host",
        ),
        (
            "extern crate busbar_plugin_sdk as sdk; use sdk::{typed, ffi};",
            "ffi",
        ),
        ("use {busbar_plugin_sdk as sdk, sdk::wire};", "wire"),
        (
            "use ::busbar_plugin_sdk as sdk; use self::sdk::kinds;",
            "kinds",
        ),
        (
            "use c::Host; use b::host as c; use a as b; use busbar_plugin_sdk as a;",
            "host::Host",
        ),
        (
            "use busbar_plugin_sdk as sdk; fn f() { Vec::<sdk::RawOut>::new(); }",
            "RawOut",
        ),
    ] {
        assert_eq!(scan(src), [(1, format!("{ROOT}::{path}"))], "{src}");
    }
}

#[test]
fn globs_that_hide_a_wire_path_are_reported() {
    for (src, path) in [
        ("use busbar_plugin_sdk::*;", "*"),
        ("use busbar_plugin_sdk::{typed::Fail, *};", "*"),
        ("use busbar_plugin_sdk::host::*;", "host::*"),
        ("use busbar_plugin_sdk as sdk; use sdk::auth::*;", "auth::*"),
    ] {
        assert_eq!(scan(src), [(1, format!("{ROOT}::{path}"))], "{src}");
    }
    assert!(scan("use busbar_plugin_sdk::http1::*; use super::*;").is_empty());
}

#[test]
fn a_binding_is_not_a_path_segment() {
    for src in [
        "use busbar_plugin_sdk::{typed as wire, count as call};",
        "use busbar_plugin_sdk::http1; fn f() { http1::x(); }",
        "use busbar_plugin_sdk::host::{level, HostExt};",
        "mod auth { pub mod tag {} } use auth::tag; fn f() { auth::tag::x(); }",
        "use busbar_plugin_sdk::auth; use crate::{auth::tag}; use other::auth::tag as t;",
        "use busbar_plugin_sdk::auth; mod m { use auth::auth; }",
    ] {
        assert!(scan(src).is_empty(), "{src}");
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
