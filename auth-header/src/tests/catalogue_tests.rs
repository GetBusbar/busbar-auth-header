// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The error numbers the plugin states against its own `docs/diagnostics.json` (PLUGIN-ERROR-CODES
//! 2.7): every number `Describe::errors` carries has exactly one row, and no row is unstated.

const DIAGNOSTICS_JSON: &str = include_str!("../../../docs/diagnostics.json");

fn rows() -> Vec<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(DIAGNOSTICS_JSON)
        .expect("docs/diagnostics.json is JSON")
        .as_array()
        .expect("docs/diagnostics.json is an array of rows")
        .clone()
}

/// The stated numbers are strictly ascending and are exactly the rows' numbers.
#[test]
fn the_stated_errors_are_the_documented_rows() {
    assert!(
        crate::ERRORS.windows(2).all(|w| w[0] < w[1]),
        "ERRORS is strictly ascending"
    );
    let documented: Vec<u64> = rows()
        .iter()
        .map(|r| r["number"].as_u64().unwrap())
        .collect();
    let stated: Vec<u64> = crate::ERRORS.iter().map(|n| u64::from(*n)).collect();
    assert_eq!(stated, documented);
}

/// Each row names this plugin, and its code is `BUSBAR-<plugin>-<number>`: no row mimics a core code
/// (a core code has no plugin word and no letter after `BUSBAR-`).
#[test]
fn no_row_mimics_a_core_code() {
    for row in rows() {
        let number = row["number"].as_u64().unwrap();
        assert_eq!(row["plugin"], "busbar-auth-header");
        assert_eq!(
            row["code"].as_str().unwrap(),
            format!("BUSBAR-busbar-auth-header-{number}")
        );
        assert_eq!(row["since"], "1.6.0");
        for field in ["slug", "title", "summary", "action"] {
            assert!(
                !row[field].as_str().unwrap_or_default().is_empty(),
                "{number}: {field} is written"
            );
        }
    }
}
