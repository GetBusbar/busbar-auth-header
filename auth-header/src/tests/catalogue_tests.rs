// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `crate::ERRORS` matches `docs/diagnostics.json` in order and plugin code format.

const DIAGNOSTICS_JSON: &str = include_str!("../../../docs/diagnostics.json");

fn rows() -> Vec<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(DIAGNOSTICS_JSON)
        .expect("docs/diagnostics.json is JSON")
        .as_array()
        .expect("docs/diagnostics.json is an array of rows")
        .clone()
}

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
