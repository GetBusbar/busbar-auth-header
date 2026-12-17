// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STYLES AND THEIR PRESENTATION: `bearer`, `api-key`, `query-key`, `basic` and a
//! credential-family table. An instance binds one style to its settings
//! (`crate::opening::open_binding`); the per-request `outbound` call presents through the
//! [`Binding`] in either credential mode ([`Mode`]). The header-value rule is this module's own
//! ([`is_legal_header_value`]).

use std::collections::BTreeMap;

use busbar_plugin_sdk::secure::SecureVec;
use serde::Deserialize;

/// `authorization: Bearer <credential>`.
pub const BEARER: &str = "bearer";
/// The credential in a custom header (`api-key` unless settings name another).
pub const API_KEY: &str = "api-key";
/// The credential as a QUERY PARAMETER on the request target (`?key=<credential>` unless
/// settings name another `param`), never a header.
pub const QUERY_KEY: &str = "query-key";
/// `authorization: Basic <base64(user:credential)>` (RFC 7617): the credential is the password, the
/// settings name the `user`.
pub const BASIC: &str = "basic";
/// The query parameter [`QUERY_KEY`] presents under when the settings name none.
pub const QUERY_KEY_DEFAULT_PARAM: &str = "key";

/// How one static credential is presented (the contract's `CredentialHeader`, as settings data):
/// `authorization: Bearer <credential>` (`header` absent), or the credential in `header`.
/// Nonblank credential bytes are preserved. A raw header's `trim_start` removes leading
/// Unicode whitespace when explicitly selected.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    /// The raw header; absent = bearer.
    #[serde(default)]
    pub header: Option<String>,
    /// Also trim leading Unicode whitespace before presenting a raw header value.
    #[serde(default)]
    pub trim_start: bool,
}

impl Presentation {
    /// `authorization: Bearer <credential>`.
    pub const BEARER: Presentation = Presentation {
        header: None,
        trim_start: false,
    };

    /// The credential in `header`, preserving its nonblank bytes.
    pub fn raw(header: impl Into<String>) -> Self {
        Self {
            header: Some(header.into()),
            trim_start: false,
        }
    }
}

/// One credential-family row (the contract's `CredentialFamily`): a credential starting with
/// `prefix` (leading whitespace trimmed) is presented as `presented`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "Row")]
pub struct Family {
    /// The credential prefix.
    pub prefix: String,
    /// How a credential of the family is presented.
    pub presented: Presentation,
}

/// A family row's settings form: one flat object, `prefix` then the [`Presentation`]'s own keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    prefix: String,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    trim_start: bool,
}

impl From<Row> for Family {
    fn from(row: Row) -> Self {
        Self {
            prefix: row.prefix,
            presented: Presentation {
                header: row.header,
                trim_start: row.trim_start,
            },
        }
    }
}

/// The mode a credential is presented in: the binding's own, or a forwarded caller credential
/// (the caller's credential, lent as `O_CALLER_CRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The operator's own credential, read through custody on each call.
    Own,
    /// The caller's verified credential.
    Passthrough,
}

/// What presenting one credential came to.
pub enum Presented<'a> {
    /// Its field was emitted.
    Sent,
    /// No credential (blank, or trimmed to nothing): no field, and no fault.
    Absent,
    /// It holds a byte no header value may carry: no field. The presentation that refused it names
    /// the diagnostic.
    Unpresentable(&'a Presentation),
}

/// One bound style (the contract's `EgressScheme::Static`): the family table, the presentation by
/// mode, and whether the field is a query parameter. It holds no credential: the own credential is read through
/// custody on every call, the caller's is lent with the call.
#[derive(Debug)]
pub struct Binding {
    /// Each family prefix, with its first row's position and presentation.
    pub(crate) families: BTreeMap<String, (usize, Presentation)>,
    /// How an own credential that matches no family is presented.
    pub(crate) own: Presentation,
    /// How a forwarded caller credential that matches no family is presented.
    /// Absent when both modes use the same presentation.
    pub(crate) passthrough: Option<Presentation>,
    /// Whether the field is a query parameter ([`QUERY_KEY`]), not a header.
    pub(crate) query: bool,
    /// Sorted, distinct byte lengths of nonempty family prefixes.
    pub(crate) prefix_lengths: Vec<usize>,
    /// [`BASIC`]'s user: the own credential is its password, presented as
    /// `authorization: Basic <base64(user:password)>`. `None` for every other style.
    pub(crate) user: Option<String>,
}

impl Binding {
    /// Select the first family whose prefix matches the trimmed credential, or the mode's
    /// fallback. Return the trimmed slice when family matching computed it.
    pub(crate) fn presentation<'a>(
        &self,
        credential: &'a str,
        mode: Mode,
    ) -> (&Presentation, Option<&'a str>) {
        let trimmed = (!self.families.is_empty()).then(|| credential.trim_start());
        if let Some(trimmed) = trimmed {
            // Probe configured lengths on char boundaries. The lowest matching row wins.
            let mut best = None;
            for &end in &self.prefix_lengths {
                if end > trimmed.len() {
                    break;
                }
                let Some(prefix) = trimmed.get(..end) else {
                    continue;
                };
                let Some((row, presentation)) = self.families.get(prefix) else {
                    continue;
                };
                if *row == 0 {
                    return (presentation, Some(trimmed));
                }
                if best.is_none_or(|(first, _)| *row < first) {
                    best = Some((*row, presentation));
                }
            }
            if let Some((_, presentation)) = best {
                return (presentation, Some(trimmed));
            }
        }
        let fallback = match mode {
            Mode::Own => &self.own,
            Mode::Passthrough => self.passthrough.as_ref().unwrap_or(&self.own),
        };
        (fallback, trimmed)
    }

    /// Present `credential` in `mode` BY REFERENCE, in one pass: `emit(name, value)` once, or never
    /// (no credential, or one that cannot be presented).
    #[cfg(test)]
    pub fn present(
        &self,
        credential: &str,
        mode: Mode,
        emit: impl FnOnce(&str, &[u8]),
    ) -> Presented<'_> {
        self.present_with_bearer(credential, mode, None, emit)
    }

    /// Present `credential` in `mode` BY REFERENCE, reusing `canonical_bearer` when the selected
    /// presentation is Bearer and the caller's original header already carried exact `Bearer `.
    pub(crate) fn present_with_bearer(
        &self,
        credential: &str,
        mode: Mode,
        canonical_bearer: Option<&[u8]>,
        emit: impl FnOnce(&str, &[u8]),
    ) -> Presented<'_> {
        // Blank but for optional whitespace (SP and HTAB, RFC 9110 §5.6.3) is no credential.
        let unpadded = credential.trim_start_matches([' ', '\t']);
        if unpadded.is_empty() {
            return Presented::Absent;
        }
        // Space and tab are also Unicode whitespace, so family matching can start after them.
        let (presentation, trimmed) = self.presentation(unpadded, mode);
        let value = if presentation.trim_start && presentation.header.is_some() {
            trimmed.unwrap_or_else(|| unpadded.trim_start())
        } else {
            credential
        };
        if value.is_empty() {
            return Presented::Absent;
        }
        // RFC 7617 §2 forbids ASCII control characters (including HTAB) in Basic passwords: an own
        // Basic password takes that stricter rule in place of the header rule, in one pass.
        let basic_own = presentation.header.is_none() && mode == Mode::Own && self.user.is_some();
        let legal = if basic_own {
            !value
                .bytes()
                .fold(false, |ctl, b| ctl | b.is_ascii_control())
        } else {
            is_legal_header_value(value)
        };
        if !legal {
            return Presented::Unpresentable(presentation);
        }
        match (&presentation.header, mode, &self.user) {
            (Some(header), ..) => emit(header, value.as_bytes()),
            // A basic binding reads no family table and no presentation setting, so its own
            // credential is always presented here; a caller's forwards as a bearer.
            (None, Mode::Own, Some(user)) => {
                with_basic(user, value, |basic| emit(BEARER_HEADER, basic));
            }
            (None, ..) => {
                if let Some(bearer) = canonical_bearer {
                    emit(BEARER_HEADER, bearer);
                } else {
                    with_bearer(value, |bearer| emit(BEARER_HEADER, bearer));
                }
            }
        }
        Presented::Sent
    }
}

/// The header a bearer presents in.
pub(crate) const BEARER_HEADER: &str = "authorization";

/// The bearer scheme's prefix (`Authorization: Bearer <key>`).
pub(crate) const BEARER_PREFIX: &[u8] = b"Bearer ";

/// The basic scheme's prefix (`Authorization: Basic <base64(user:password)>`, RFC 7617).
const BASIC_PREFIX: &[u8] = b"Basic ";

/// Run `f` over `Bearer <key>`, staged ([`with_staged`]).
fn with_bearer(key: &str, f: impl FnOnce(&[u8])) {
    with_staged(
        BEARER_PREFIX.len() + key.len(),
        |value| {
            let (prefix, rest) = value.split_at_mut(BEARER_PREFIX.len());
            prefix.copy_from_slice(BEARER_PREFIX);
            rest.copy_from_slice(key.as_bytes());
        },
        f,
    );
}

/// Run `f` over `Basic <base64(user:password)>` (RFC 7617), staged ([`with_staged`]): the
/// `user:password` text is encoded as it is read, never assembled in a buffer of its own.
fn with_basic(user: &str, password: &str, f: impl FnOnce(&[u8])) {
    let plain = user.len() + 1 + password.len();
    with_staged(
        BASIC_PREFIX.len() + plain.div_ceil(3) * 4,
        |value| {
            let (prefix, rest) = value.split_at_mut(BASIC_PREFIX.len());
            prefix.copy_from_slice(BASIC_PREFIX);
            base64_into(
                user.bytes()
                    .chain(core::iter::once(b':'))
                    .chain(password.bytes()),
                rest,
            );
        },
        f,
    );
}

/// The RFC 4648 §4 base64 alphabet.
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Write `bytes` into `out` as RFC 4648 §4 base64, padded: `out` holds exactly four bytes per three
/// input bytes or part of three.
fn base64_into(mut bytes: impl Iterator<Item = u8>, out: &mut [u8]) {
    for quad in out.as_chunks_mut::<4>().0 {
        let Some(a) = bytes.next() else { break };
        let b = bytes.next();
        let c = bytes.next();
        let (b0, c0) = (b.unwrap_or(0), c.unwrap_or(0));
        let sextet = |i: u8| BASE64[usize::from(i & 0x3F)];
        quad[0] = sextet(a >> 2);
        quad[1] = sextet((a << 4) | (b0 >> 4));
        quad[2] = if b.is_some() {
            sextet((b0 << 2) | (c0 >> 6))
        } else {
            b'='
        };
        quad[3] = if c.is_some() { sextet(c0) } else { b'=' };
    }
}

/// Run `f` over a value of `len` bytes that `fill` writes, staged on the stack: in 512 bytes when it
/// fits (an API key), in 4 KiB when that fits (a JWT), else in one exact-size heap buffer. Each is
/// wiped when it drops. The stack buffer is sized to the value because zeroing it is most of what
/// staging costs.
fn with_staged(len: usize, fill: impl FnOnce(&mut [u8]), f: impl FnOnce(&[u8])) {
    if len <= 512 {
        staged::<512>(len, fill, f);
    } else if len <= 4096 {
        staged::<4096>(len, fill, f);
    } else {
        let mut value = SecureVec::zeroed(len);
        fill(&mut value[..]);
        f(&value);
    }
}

/// [`with_staged`] in a stack buffer of `N` bytes. Only its first `len` bytes ever hold credential
/// bytes, so only those are wiped: a volatile wipe of the whole buffer per request would cost more
/// than the presentation itself.
fn staged<const N: usize>(len: usize, fill: impl FnOnce(&mut [u8]), f: impl FnOnce(&[u8])) {
    let mut buf = [0_u8; N];
    let staged = Wiped(&mut buf[..len]);
    fill(staged.0);
    f(staged.0);
}

/// Whether `s` is a legal header value: byte for byte the rule `HeaderValue::from_str` applies
/// (visible ASCII, obs-text and HTAB; no control byte and no DEL). Every byte is judged, with no
/// early exit, so the rule runs a block of bytes at a time: a credential is short and legal.
pub(crate) fn is_legal_header_value(s: &str) -> bool {
    s.bytes().fold(true, |legal, b| {
        legal & ((b >= 0x20 && b != 0x7F) || b == b'\t')
    })
}

/// A staged stack slice, wiped when it drops (also on unwind out of the caller's closure).
struct Wiped<'a>(&'a mut [u8]);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        // Keep the optimizer from discarding the fill of the credential-bearing prefix.
        self.0.fill(0);
        zeroize::optimization_barrier(&*self.0);
    }
}

#[cfg(test)]
#[path = "tests/present_tests.rs"]
mod tests;
