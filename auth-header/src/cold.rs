// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold diagnostic formatting for unpresentable credentials, kept out of line from the request path.

use busbar_plugin_sdk::host::{level, HostExt};

use crate::present::{Binding, Presentation, BEARER_HEADER};

/// Diagnostic numbers matching `docs/diagnostics.json`.
pub(crate) mod diag {
    pub const CREDENTIAL_INVALID_BYTES: u16 = 4030;
    pub const APIKEY_INVALID_BYTES: u16 = 4032;
    pub const AUTH_INVALID_HEADER_BYTES: u16 = 4033;
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Cause {
    InvalidByte,
    NotUtf8,
}

/// Format diagnostic `(error_number, message)` naming only the target field and cause, never credential bytes.
#[cold]
#[inline(never)]
pub(crate) fn line(binding: &Binding, presentation: &Presentation, cause: Cause) -> (u16, String) {
    let (control, family) = match cause {
        Cause::InvalidByte => ("ASCII control character", "e.g. a trailing newline"),
        Cause::NotUtf8 => ("not valid UTF-8", "not valid UTF-8"),
    };
    let field = presentation.header.as_deref().unwrap_or(BEARER_HEADER);
    if binding.query {
        (
            diag::APIKEY_INVALID_BYTES,
            format!("egress credential contains invalid bytes ({control}); refusing the call. param={field}"),
        )
    } else if !binding.families.is_empty() {
        (
            diag::CREDENTIAL_INVALID_BYTES,
            format!("auth credential contains bytes invalid for an HTTP header value ({family}); refusing the call. header={field}"),
        )
    } else if presentation.header.is_some() {
        (
            diag::APIKEY_INVALID_BYTES,
            format!("egress credential contains invalid header bytes ({control}); refusing the call. header={field}"),
        )
    } else {
        (
            diag::AUTH_INVALID_HEADER_BYTES,
            format!("authorization credential contains invalid header bytes ({control}); refusing the call. header={field}"),
        )
    }
}

#[cold]
#[inline(never)]
pub(crate) fn raise(
    h: &impl HostExt,
    binding: &Binding,
    presentation: &Presentation,
    cause: Cause,
) {
    let (number, text) = line(binding, presentation, cause);
    h.log_error(level::WARN, number, &text);
}
