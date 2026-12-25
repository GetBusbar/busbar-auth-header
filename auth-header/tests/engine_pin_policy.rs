// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Holds the engine pin to one commit, and the documentation to what `.busbar-ref` really names.

/// The tag the sdk row follows; Cargo.lock holds the commit it stood at.
const TAG: &str = "engine-green";

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The value of `key = "..."` in an inline dependency row.
fn field<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let (_, value) = row.split_once(&format!(" {key} = \""))?;
    value.split('"').next()
}

/// The commit `package` is locked to, after checking that its source carries `selector`.
fn locked_commit(lock: &str, package: &str, selector: &str) -> String {
    let entry = lock
        .split("[[package]]")
        .find(|e| e.contains(&format!("\nname = \"{package}\"\n")))
        .unwrap_or_else(|| panic!("Cargo.lock has no {package}"));
    let source = entry
        .lines()
        .find_map(|l| l.strip_prefix("source = \""))
        .unwrap_or_else(|| panic!("{package} has no source"))
        .trim_end_matches('"');
    let (from, commit) = source.split_once('#').unwrap_or((source, ""));
    assert!(
        from.ends_with(&format!("?{selector}")),
        "{package} is locked from {from}, but the manifest row names {selector}"
    );
    assert!(is_commit(commit), "{package} is locked to `{commit}`");
    commit.to_owned()
}

#[test]
fn the_engine_pin_is_one_commit_and_documented_as_what_it_is() {
    let manifest = read("Cargo.toml");
    let row = manifest
        .lines()
        .find(|l| l.starts_with("busbar-plugin-sdk = "))
        .expect("the root sdk row");
    assert_eq!(field(row, "tag"), Some(TAG), "the sdk row: {row}");
    assert_eq!(field(row, "rev"), None, "the sdk row: {row}");
    assert_eq!(field(row, "branch"), None, "the sdk row: {row}");

    let lock = read("Cargo.lock");
    let selector = format!("tag={TAG}");
    let sdk = locked_commit(&lock, "busbar-plugin-sdk", &selector);
    assert_eq!(sdk, locked_commit(&lock, "busbar-ffi", &selector));

    // The repo names the tag; CI rewrites the file to the commit that tag is locked to.
    let pin_file = read(".busbar-ref");
    let pin = pin_file.split_whitespace().next().expect("a pin");
    assert!(
        pin == TAG || pin == sdk,
        "`.busbar-ref` names `{pin}`, neither `{TAG}` nor the locked commit {sdk}"
    );

    // Judged by the manifest's tag, not by `.busbar-ref`, so CI's rewrite cannot excuse a wrong claim.
    for (rel, wrong, right) in [
        (
            "CONTRIBUTING.md",
            "commit in `.busbar-ref`",
            "tag in `.busbar-ref`",
        ),
        (
            "auth-header/Cargo.toml",
            "rev in the repo's `.busbar-ref`",
            "tag in the repo's `.busbar-ref`",
        ),
    ] {
        let text = read(rel);
        assert!(
            !text.contains(wrong),
            "{rel} says \"{wrong}\", but the engine pin is the tag `{TAG}`"
        );
        assert!(text.contains(right), "{rel} does not say \"{right}\"");
    }
}
