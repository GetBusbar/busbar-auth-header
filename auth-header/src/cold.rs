// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the refusal and diagnostic
//! text they word only when a binding is refused or a credential cannot be presented, kept out of
//! line and outside the request-path marker.

use std::fmt;

use busbar_plugin_abi::host::{level, Host, HostExt};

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

/// Raise one diagnostic line (WARN, with its declared error number) in this call's log. Called only
/// when a credential cannot be presented, never for a request that is served.
#[cold]
#[inline(never)]
pub(crate) fn diag(h: &Host, number: u16, text: &str) {
    h.log_error(level::WARN, number, text);
}
