// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `header` plugin through the SDK's auth suite (IF 14), on the safe test host: the generic cases
//! (describe, open, close, the entry guard, zeroize) for each of the four styles, on the plugin's own
//! `PLUGIN` and, in CI, its release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw
//! door.
//!
//! These replace the old door tests (`conformance`, `conformance_unported`, `fields_alloc`,
//! `invalid_utf8_reason`). The door's ABI cases (statement, layout fingerprints, wrong kind, linked
//! against dropped-in identity) are the suite's generic cases now; the outbound behaviours they
//! scripted per style (each style's field, the not-UTF-8 reason, the keyless and unpresentable
//! credentials, the F_CACHE_S fact) are table rows in the logic crate's `instance_tests` and
//! `vocab_tests`, over the real `answer`. The allocation-count test is dropped: it counted the old
//! door's loans, which no longer exist, and the answer is one `Reply` write.

use busbar_auth_header::PLUGIN;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

/// A config per style, in the operator's form: the style, no credential (a keyless binding that only
/// forwards the caller's credential), the style's settings.
const CONFIGS: [&[u8]; 4] = [
    br#"{"style":"bearer"}"#,
    br#"{"style":"api-key","settings":{"header":"x-api-key"}}"#,
    br#"{"style":"query-key","settings":{"param":"key"}}"#,
    br#"{"style":"basic","settings":{"user":"u"}}"#,
];

#[test]
fn every_style_passes_the_generic_auth_suite() {
    for config in CONFIGS {
        suites::auth(&PLUGIN, config, FakeNeeds::new(), &[]);
    }
}

/// A 1.5.5 bag's `protocol` label is not a setting of any style: `open` drops it and hands the
/// canonical config back, and the canonical config is a fixed point.
#[test]
fn a_legacy_protocol_label_is_dropped_on_open() {
    let canonical: &[u8] = br#"{"style":"api-key","settings":{"header":"x-api-key"}}"#;
    suites::migrate(
        &PLUGIN,
        br#"{"style":"api-key","settings":{"header":"x-api-key","protocol":"p"}}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(canonical),
            core_cfg: &[],
        },
    );
    suites::migrate(
        &PLUGIN,
        canonical,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}
