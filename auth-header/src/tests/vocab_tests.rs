// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-STYLE-VOCAB (IF 12.18, P r15): the instance opens with every `{style, settings}` shape core's
//! dialect table writes (`CORE_DIALECT_STYLES`; each key present and absent) and presents the
//! documented field. A core-vocabulary key this plugin refused or ignored fails the case.

use crate::instance::Header;

/// The `(name, value)` pairs of the headers `credential` presents under `config`, own mode.
fn presented(config: &str, credential: &str) -> Vec<(String, String)> {
    let h = Header::from_config(config.as_bytes()).unwrap_or_else(|f| {
        panic!("core's vocabulary opens: {config}: {}", f.text());
    });
    let mut fields = Vec::new();
    let emitted = h.binding.present_own(credential, |n, v| {
        fields.push((n.to_string(), String::from_utf8(v.to_vec()).unwrap()))
    });
    assert_eq!(emitted, !fields.is_empty());
    fields
}

fn pair(n: &str, v: &str) -> Vec<(String, String)> {
    vec![(n.to_string(), v.to_string())]
}

/// `Header` with no `key_header` is `bearer`; `own` and `passthrough` are `{"header": h}` or `{}`;
/// `protocol` is core's resolved word.
#[test]
fn the_bearer_shapes_core_writes_open_and_present() {
    for config in [
        r#"{"style":"bearer"}"#,
        r#"{"style":"bearer","settings":{}}"#,
        r#"{"style":"bearer","settings":{"own":{},"passthrough":{},"protocol":"openai"}}"#,
    ] {
        assert_eq!(
            presented(config, "sk-1"),
            pair("authorization", "Bearer sk-1"),
            "{config}"
        );
    }
}

/// `Header` with a `key_header` is `api-key` with `header` = it.
#[test]
fn the_api_key_shapes_core_writes_open_and_present() {
    assert_eq!(
        presented(
            r#"{"style":"api-key","settings":{"header":"x-api-key","own":{"header":"x-api-key"},"passthrough":{},"protocol":"anthropic"}}"#,
            "sk-1"
        ),
        pair("x-api-key", "sk-1")
    );
    assert_eq!(
        presented(
            r#"{"style":"api-key","settings":{"header":"x-goog-api-key","own":{"header":"x-goog-api-key"},"protocol":"gemini"}}"#,
            "sk-1"
        ),
        pair("x-goog-api-key", "sk-1")
    );
}

/// A `families` row is `{prefix, header (omitted = bearer), trim_start (omitted = false)}`.
#[test]
fn the_family_rows_core_writes_open() {
    let config = r#"{"style":"api-key","settings":{"header":"x-api-key","families":[{"prefix":"sk-ant-api","header":"x-api-key","trim_start":true},{"prefix":"sk-ant-oat"}],"passthrough":{},"protocol":"anthropic"}}"#;
    assert_eq!(
        presented(config, " sk-ant-api03-k"),
        pair("x-api-key", "sk-ant-api03-k")
    );
    assert_eq!(
        presented(config, "sk-ant-oat01-k"),
        pair("authorization", "Bearer sk-ant-oat01-k")
    );
}

/// `x-goog-api-key` and `query-key` are this plugin's own words, never a core dialect's.
#[test]
fn the_plugins_own_styles_present() {
    assert_eq!(
        presented(r#"{"style":"x-goog-api-key"}"#, "sk-1"),
        pair("x-goog-api-key", "sk-1")
    );
    let h = Header::from_config(br#"{"style":"query-key","settings":{"param":"key"}}"#).unwrap();
    assert!(h.binding.query());
}
