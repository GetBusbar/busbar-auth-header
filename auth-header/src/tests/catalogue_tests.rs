// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The declared diagnostics against the core catalogue the crate is pinned to.

const DECLARES_JSON: &str = include_str!("../../declares.json");

/// The core catalogue at `BUSBAR_CHECKOUT` (busbar at `.busbar-ref`; CI exports it), as its
/// path and the codes its `diagnostics!` table holds (each entry opens `NAME = NNNN, Class, ..`).
/// Unset or unreadable fails the test: it never passes vacuously.
fn core_catalogue() -> (std::path::PathBuf, std::collections::BTreeSet<u64>) {
    let busbar = std::env::var_os("BUSBAR_CHECKOUT").expect(
        "BUSBAR_CHECKOUT is unset: the core catalogue is busbar's at .busbar-ref (CI exports it)",
    );
    let path = std::path::PathBuf::from(busbar).join("crates/busbar-kernel/src/diagnostics/mod.rs");
    let catalog = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the core catalogue at {}: {e}", path.display()));
    let held = catalog
        .lines()
        .filter_map(|l| l.trim().split_once(" = "))
        .filter(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
        .filter_map(|(_, rest)| rest.split_once(','))
        .filter_map(|(n, _)| n.trim().parse().ok())
        .collect();
    (path, held)
}

/// NO DECLARED CODE IS ONE THE CORE'S CATALOGUE HOLDS: the core at `.busbar-ref` (`BUSBAR_CHECKOUT`,
/// `crates/busbar-kernel/src/diagnostics/mod.rs`) refuses a plugin that declares a code its
/// catalogue already holds, so a collision is a busbar that does not boot.
#[test]
fn no_declared_code_is_one_the_core_catalogue_holds() {
    let (path, held) = core_catalogue();
    assert!(
        !held.is_empty(),
        "no `code = N` row read from {}",
        path.display()
    );
    let declares: serde_json::Value = serde_json::from_str(DECLARES_JSON).unwrap();
    for d in declares["diagnostics"].as_array().unwrap() {
        let code = d["code"].as_u64().unwrap();
        assert!(
            !held.contains(&code),
            "BUSBAR-{code:04} ({}) is a code the core catalogue at {} already holds",
            d["slug"],
            path.display()
        );
    }
}

/// EVERY CODE THE PLUGIN RAISES IS DECLARED BY THE PLUGIN OR HELD BY THE CORE CATALOGUE. The
/// Statement's diagnostic ids (`abi_str("BUSBAR-NNNN")` in `src/lib.rs`) are resolved by the host
/// from the core's entries plus the plugins' declared ones, so a code in neither would log without
/// its slug, title and action.
#[test]
fn every_raised_code_is_declared_here_or_held_by_the_core_catalogue() {
    let (_, held) = core_catalogue();
    let declares: serde_json::Value = serde_json::from_str(DECLARES_JSON).unwrap();
    let declared: std::collections::BTreeSet<u64> = declares["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_u64().unwrap())
        .collect();
    let lib = include_str!("../lib.rs");
    let raised: Vec<u64> = lib
        .split("\"BUSBAR-")
        .skip(1)
        .map(|rest| {
            rest.get(..4)
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| {
                    panic!("a \"BUSBAR-\" in src/lib.rs is not followed by four digits")
                })
        })
        .collect();
    assert!(
        !raised.is_empty(),
        "no \"BUSBAR-NNNN\" code read from src/lib.rs"
    );
    for code in raised {
        assert!(
            declared.contains(&code) || held.contains(&code),
            "BUSBAR-{code:04} is raised but neither declared by the plugin nor held by the core catalogue"
        );
    }
}
