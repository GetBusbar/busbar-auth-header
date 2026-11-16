// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound auth plugin presenting credentials as `bearer`, `api-key`, `query-key`, or `basic`
//! headers/parameters in own-secret (via custody) or caller-passthrough mode.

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

mod cold;
mod opening;

/// Declared diagnostic error numbers (strictly ascending, matching `docs/diagnostics.json`).
pub const ERRORS: &[u16] = &[
    cold::diag::CREDENTIAL_INVALID_BYTES,
    cold::diag::APIKEY_INVALID_BYTES,
    cold::diag::AUTH_INVALID_HEADER_BYTES,
];

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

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
