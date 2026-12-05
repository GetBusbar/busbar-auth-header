// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-header — the header-presentation auth styles, one auth-kind plugin
//!
//! `bearer`, `api-key`, `query-key` and `basic` are one mechanism: a credential presented
//! in an HTTP header (or, for `query-key`, as a query parameter; for `basic`, as the password
//! of an RFC 7617 `user:password` pair). Each style serves both the
//! operator's own bound credential and the caller's verified credential (passthrough). The plugin
//! is outbound-only: it declares `outbound` and no inbound verification, and it keeps no secret
//! (the own credential is read through custody on each call).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod instance;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod present;
// The cold sibling of the marked modules (LR-157): the diagnostic text only.
mod cold;
// Binding-open work (once per instance, never per request), outside the marker.
mod opening;

/// The error numbers this plugin's log lines carry (`Describe::errors`), strictly ascending, each
/// the `number` of a row in `docs/diagnostics.json`.
pub const ERRORS: &[u16] = &[
    cold::diag::CREDENTIAL_INVALID_BYTES,
    cold::diag::APIKEY_INVALID_BYTES,
    cold::diag::AUTH_INVALID_HEADER_BYTES,
];

/// JSON Schema of the instance config (`{style, credential, settings}`), declared in `describe`.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

// The one `typed_plugin!` line: this plugin's header, its stamp and its kind table. `former_names` is the
// 1.5.5 `module:` word `header` (IF §12.10 item 2) and the word `auth-header`, the module the 1.5.5 provider-URL
// userinfo migration writes (busbar-migrate provider_userinfo).
busbar_plugin_sdk::typed_plugin!(Auth, instance::Header, former_names: "header,auth-header");

#[cfg(test)]
#[path = "tests/catalogue_tests.rs"]
mod catalogue_tests;

#[cfg(test)]
mod settings_schema_tests;

#[cfg(test)]
#[path = "tests/support.rs"]
mod test_support;

#[cfg(test)]
#[path = "tests/vocab_tests.rs"]
mod vocab_tests;

#[cfg(test)]
#[path = "tests/rc1_promises.rs"]
mod rc1_promises;
