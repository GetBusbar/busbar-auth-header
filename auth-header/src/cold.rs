// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the diagnostic a request
//! raises only when its credential cannot be presented, worded when it is raised, kept out of line
//! and outside the request-path marker.

use busbar_plugin_abi::host::{level, Host, HostExt};

use crate::present::{Binding, Presentation, BEARER_HEADER};

/// The error numbers this plugin states (PLUGIN-ERROR-CODES, `Describe::errors`), each the number
/// of a `docs/diagnostics.json` row. 4013 and 7087 were core's retired numbers, raised by this
/// plugin before 1.6.0; it now takes its own (4032, 4033) beside its 4030.
pub(crate) mod diag {
    /// A credential-family table's credential omitted for invalid bytes.
    pub const CREDENTIAL_INVALID_BYTES: u16 = 4030;
    /// A static header, or a query parameter, omitted for invalid bytes (the named value,
    /// `header=` or `param=`, tells the two apart).
    pub const APIKEY_INVALID_BYTES: u16 = 4032;
    /// A bearer omitted for invalid bytes.
    pub const AUTH_INVALID_HEADER_BYTES: u16 = 4033;
}

/// Why a credential presented nothing: the reason its diagnostic gives.
#[derive(Clone, Copy)]
pub(crate) enum Cause {
    /// The credential holds a byte no header value may carry (1.5.5's reason).
    InvalidByte,
    /// A caller's credential is not valid UTF-8.
    NotUtf8,
}

/// The diagnostic for a credential `presentation` could not present under `binding`: its error
/// number, then the message and the line's named values as ` name=value` (the field the credential would
/// have ridden in, a header or a parameter, and the reason; never credential bytes). A caller credential that is
/// not valid UTF-8 says so, in place of 1.5.5's reason (it need hold no control character).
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
            format!("egress credential contains invalid bytes ({control}); omitting the auth query parameter — upstream will reject with 401 param={field}"),
        )
    } else if !binding.families.is_empty() {
        (
            diag::CREDENTIAL_INVALID_BYTES,
            format!("auth credential contains bytes invalid for an HTTP header value ({family}); omitting the credential header — upstream will return 401, check the key configuration header={field}"),
        )
    } else if presentation.header.is_some() {
        (
            diag::APIKEY_INVALID_BYTES,
            format!("egress credential contains invalid header bytes ({control}); omitting auth header — upstream will reject with 401 header={field}"),
        )
    } else {
        (
            diag::AUTH_INVALID_HEADER_BYTES,
            format!("authorization credential contains invalid header bytes ({control}); omitting auth header — upstream will reject with 401 header={field}"),
        )
    }
}

/// Raise the diagnostic (WARN, with its declared error number) in this call's log. Called only
/// when a credential cannot be presented, never for a request that is served.
#[cold]
#[inline(never)]
pub(crate) fn raise(h: &Host, binding: &Binding, presentation: &Presentation, cause: Cause) {
    let (number, text) = line(binding, presentation, cause);
    h.log_error(level::WARN, number, &text);
}
