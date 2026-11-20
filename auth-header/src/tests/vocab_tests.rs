// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-STYLE-VOCAB (IF 12.18, P r15): the instance opens with every `{style, settings}` shape of
//! core's style vocabulary (`bearer`, `api-key`; each key present and absent) and presents the
//! documented field. A core-vocabulary key this plugin refused or ignored fails the case.

use crate::instance::Header;

/// The `(name, value)` pairs of the headers `credential` presents under `config`, own mode.
fn presented(config: &str, credential: &str) -> Vec<(String, String)> {
    let h = Header::from_config(config.as_bytes()).unwrap_or_else(|f| {
        panic!("core's vocabulary opens: {config}: {}", f.text());
    });
    h.binding.fields(credential, crate::present::Mode::Own)
}

fn pair(n: &str, v: &str) -> Vec<(String, String)> {
    vec![(n.to_string(), v.to_string())]
}

/// `bearer`; `own` and `passthrough` are `{"header": h}` or `{}`.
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

/// `api-key` with `header` = the carrier.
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

/// A `families` row is `{prefix, header (omitted = bearer), trim_start (omitted = false)}`.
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

/// `query-key` is this plugin's own word, never core's.
#[test]
fn the_plugins_own_style_presents() {
    let h = Header::from_config(br#"{"style":"query-key","settings":{"param":"key"}}"#).unwrap();
    assert!(h.binding.query);
}
