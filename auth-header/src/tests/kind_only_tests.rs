// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies strict plugin contract boundaries: unknown keys refused, mechanism-only style names, and field-only diagnostics.

use super::*;

use crate::present::{Mode, Presentation};

fn refused_text(config: &str) -> String {
    match Header::from_config(config.as_bytes()) {
        Ok(_) => panic!("{config}: opened"),
        Err(e) => {
            assert_eq!(e.code(), refused::R_CONFIG, "{config}");
            e.text().to_string()
        }
    }
}

fn opened(config: &str) -> Header {
    Header::from_config(config.as_bytes())
        .unwrap_or_else(|e| panic!("{config}: refused: {}", e.text()))
}

#[test]
fn a_forwarded_key_is_refused_by_name_for_every_style() {
    for style in ["bearer", "api-key", "query-key", "basic"] {
        for key in ["token_url", "token_uri", "scope", "subject"] {
            let config = format!(r#"{{"style":"{style}","settings":{{"{key}":"v"}}}}"#);
            assert_eq!(
                refused_text(&config),
                format!("settings: unknown key `{key}`"),
                "{config}"
            );
        }
    }
}

#[test]
fn no_style_is_named_for_one_upstream() {
    assert_eq!(
        STYLES.as_slice(),
        ["bearer", "api-key", "query-key", "basic"].as_slice()
    );
    assert_eq!(
        refused_text(r#"{"style":"x-goog-api-key"}"#),
        "settings: outbound auth style `x-goog-api-key` is not served by this plugin"
    );
    let h = opened(r#"{"style":"api-key","settings":{"header":"x-goog-api-key"}}"#);
    assert_eq!(h.binding.own, Presentation::raw("x-goog-api-key"));
}

#[test]
fn a_diagnostic_names_only_the_field() {
    for config in [
        r#"{"style":"bearer","settings":{"protocol":"p-label"}}"#,
        r#"{"style":"api-key","settings":{"protocol":"p-label","families":[{"prefix":"fam-","header":"x-api-key"}]}}"#,
    ] {
        let h = opened(config);
        for credential in ["fam-k", "other"] {
            let (presentation, _) = h.binding.presentation(credential, Mode::Own);
            for cause in [crate::cold::Cause::InvalidByte, crate::cold::Cause::NotUtf8] {
                let (_, text) = crate::cold::line(&h.binding, presentation, cause);
                assert!(!text.contains("protocol"), "{config}: {text}");
                assert!(!text.contains("p-label"), "{config}: {text}");
                assert!(text.contains(" header="), "{config}: {text}");
            }
        }
    }
}
