// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core style vocabulary compatibility tests (`bearer`, `api-key`, `families`, `query-key`).

use crate::instance::Header;

fn presented(config: &str, credential: &str) -> Vec<(String, String)> {
    let h = Header::from_config(config.as_bytes()).unwrap_or_else(|f| {
        panic!("core's vocabulary opens: {config}: {}", f.text());
    });
    h.binding.fields(credential, crate::present::Mode::Own)
}

fn pair(n: &str, v: &str) -> Vec<(String, String)> {
    vec![(n.to_string(), v.to_string())]
}

#[test]
fn the_bearer_shapes_core_writes_open_and_present() {
    for config in [
        r#"{"style":"bearer"}"#,
        r#"{"style":"bearer","settings":{}}"#,
        r#"{"style":"bearer","settings":{"own":{},"passthrough":{}}}"#,
    ] {
        assert_eq!(
            presented(config, "sk-1"),
            pair("authorization", "Bearer sk-1"),
            "{config}"
        );
    }
}

#[test]
fn the_api_key_shapes_core_writes_open_and_present() {
    assert_eq!(
        presented(
            r#"{"style":"api-key","settings":{"header":"x-api-key","own":{"header":"x-api-key"},"passthrough":{}}}"#,
            "sk-1"
        ),
        pair("x-api-key", "sk-1")
    );
    assert_eq!(
        presented(
            r#"{"style":"api-key","settings":{"header":"x-other-key","own":{"header":"x-other-key"}}}"#,
            "sk-1"
        ),
        pair("x-other-key", "sk-1")
    );
}

#[test]
fn the_family_rows_core_writes_open() {
    let config = r#"{"style":"api-key","settings":{"header":"x-api-key","families":[{"prefix":"fam-a","header":"x-api-key","trim_start":true},{"prefix":"fam-b"}],"passthrough":{}}}"#;
    assert_eq!(
        presented(config, " fam-a03-k"),
        pair("x-api-key", "fam-a03-k")
    );
    assert_eq!(
        presented(config, "fam-b01-k"),
        pair("authorization", "Bearer fam-b01-k")
    );
}

#[test]
fn the_plugins_own_style_presents() {
    let h = Header::from_config(br#"{"style":"query-key","settings":{"param":"key"}}"#).unwrap();
    assert!(h.binding.query);
}
