// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema and the real config judgement agree on representative instance configs.

use super::*;
use serde_json::{json, Value};

fn check(cases: &[(Value, bool)]) {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("valid settings schema");
    for (config, accepted) in cases {
        let bytes = serde_json::to_vec(config).expect("config JSON");
        assert_eq!(validator.is_valid(config), *accepted, "schema: {config}");
        assert_eq!(
            instance::Header::from_config(&bytes).is_ok(),
            *accepted,
            "judgement: {config}"
        );
    }
}

#[test]
fn the_schema_matches_the_config_judgement() {
    check(&[
        (json!({"style": "bearer"}), true),
        (
            json!({"style": "bearer", "credential": {"$secret": 1}}),
            true,
        ),
        (
            json!({"style": "api-key", "credential": {"$secret": 2}, "settings": {"header": "x-api-key"}}),
            true,
        ),
        (
            json!({"style": "query-key", "credential": {"$secret": 3}, "settings": {"param": "key"}}),
            true,
        ),
        (
            json!({"style": "basic", "credential": {"$secret": 4}, "settings": {"user": "u"}}),
            true,
        ),
        (
            json!({"style": "bearer", "settings": {"families": [], "protocol": "p"}}),
            true,
        ),
        (
            json!({"style": "bearer", "settings": {"token_url": false}}),
            false,
        ),
        // Refused: no style, an unknown style, an unknown key at either level, a literal credential,
        // a settings key no style reads, and a config that is not an object.
        (json!({}), false),
        (json!({"style": "other"}), false),
        (json!({"style": "x-goog-api-key"}), false),
        (json!({"style": "bearer", "extra": 1}), false),
        (json!({"style": "bearer", "credential": "sk-live"}), false),
        (
            json!({"style": "bearer", "settings": {"unknown": null}}),
            false,
        ),
        (json!([]), false),
        (Value::Null, false),
        // An explicit null is not omission: both levels refuse it.
        (json!({"style": "bearer", "settings": null}), false),
        (json!({"style": "bearer", "credential": null}), false),
    ]);
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    for key in schema["properties"]["settings"]["properties"]
        .as_object()
        .unwrap()
        .keys()
    {
        assert!(opening::known_key(key), "schema invented {key}");
    }
}

#[test]
fn the_schema_and_runtime_accept_distinct_own_and_passthrough_presentations() {
    check(&[
        (
            json!({
                "style": "bearer",
                "credential": {"$secret": 5},
                "settings": {"own": {"header": "x-own-key", "trim_start": true}, "passthrough": {}}
            }),
            true,
        ),
        (
            json!({
                "style": "api-key",
                "credential": {"$secret": 6},
                "settings": {"own": {"header": "x-own-key"}, "passthrough": {"header": "x-caller-key"}}
            }),
            true,
        ),
    ]);
}
