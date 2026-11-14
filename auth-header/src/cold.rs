// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the refusal and diagnostic
//! text they word only when a binding is refused or a credential cannot be presented, kept out of
//! line and outside the request-path marker.

use std::fmt;

/// The text `args` spell, composed once. It is called only where a refusal or a diagnostic is
/// worded (a binding refused, a credential that cannot be presented), never for a request that is
/// served.
#[cold]
#[inline(never)]
pub(crate) fn formatted(args: fmt::Arguments<'_>) -> String {
    fmt::format(args)
}

/// `parts` joined into one string of exactly their length: one allocation, which the reply's
/// `Box<str>` then takes over without a shrinking copy.
#[cold]
#[inline(never)]
pub(crate) fn joined(parts: &[&str]) -> String {
    parts.concat()
}

/// Raise one diagnostic line in this call's reply. Called only when a credential cannot be
/// presented, never for a request that is served (decision 8 keeps diagnostics off the request
/// path proper).
#[cold]
#[inline(never)]
pub(crate) fn diag(
    out: &mut busbar_contract::abi::sdk::auth_outbound::FieldsWriter<'_>,
    id: u32,
    severity: u8,
    text: String,
) {
    out.diag(id, severity, text);
}
