// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request-path credential presentation for `bearer`, `api-key`, `query-key`, and `basic` styles,
//! with stack-staged wiped buffers and RFC 9110 / RFC 7617 byte validation.

use std::collections::BTreeMap;

use busbar_plugin_sdk::secure::SecureVec;
use serde::Deserialize;

pub const BEARER: &str = "bearer";
pub const API_KEY: &str = "api-key";
pub const QUERY_KEY: &str = "query-key";
pub const BASIC: &str = "basic";
pub const QUERY_KEY_DEFAULT_PARAM: &str = "key";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub trim_start: bool,
}

impl Presentation {
    pub const BEARER: Presentation = Presentation {
        header: None,
        trim_start: false,
    };

    pub fn raw(header: impl Into<String>) -> Self {
        Self {
            header: Some(header.into()),
            trim_start: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "Row")]
pub struct Family {
    pub prefix: String,
    pub presented: Presentation,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Own,
    Passthrough,
}

pub enum Presented<'a> {
    Sent,
    Absent,
    Unpresentable(&'a Presentation),
}

#[derive(Debug)]
pub struct Binding {
    pub(crate) families: BTreeMap<String, (usize, Presentation)>,
    pub(crate) own: Presentation,
    pub(crate) passthrough: Option<Presentation>,
    pub(crate) query: bool,
    pub(crate) prefix_lengths: Vec<usize>,
    pub(crate) user: Option<String>,
}

impl Binding {
    /// Select the first family row matching the trimmed credential, or the mode fallback.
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

    #[cfg(test)]
    pub fn present(
        &self,
        credential: &str,
        mode: Mode,
        emit: impl FnOnce(&str, &[u8]),
    ) -> Presented<'_> {
        self.present_with_bearer(credential, mode, None, emit)
    }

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
        // RFC 9113 §8.2.1 forbids HTTP field values from starting or ending with SP or HTAB:
        // raw headers fail at either end, bearer headers fail at the trailing end (the `Bearer `
        // prefix starts with `B`), and query-key / own-basic are encoded rather than raw headers.
        let basic_own = presentation.header.is_none() && mode == Mode::Own && self.user.is_some();
        let legal = if basic_own {
            !value
                .bytes()
                .fold(false, |ctl, b| ctl | b.is_ascii_control())
        } else if !is_legal_header_value(value) {
            false
        } else if self.query {
            true
        } else if presentation.header.is_some() {
            !has_edge_ows(value)
        } else {
            !ends_with_ows(value)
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

pub(crate) const BEARER_HEADER: &str = "authorization";

pub(crate) const BEARER_PREFIX: &[u8] = b"Bearer ";

/// RFC 7617 Basic scheme prefix.
const BASIC_PREFIX: &[u8] = b"Basic ";

/// Stage `Bearer <key>` in a wiped buffer.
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

/// Stream-encode `Basic <base64(user:password)>` (RFC 7617) directly into the staged buffer
/// without materializing an intermediate plaintext copy.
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

/// RFC 4648 §4 standard base64 alphabet.
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 §4 padded base64 encoder into an exact-sized `out`.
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

/// Stage credential bytes in a wiped 512B/4KiB stack buffer, falling back to `SecureVec` for larger values.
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

/// Wipe only the written `len`-byte prefix so volatile zeroing scales with credential length, not `N`.
fn staged<const N: usize>(len: usize, fill: impl FnOnce(&mut [u8]), f: impl FnOnce(&[u8])) {
    let mut buf = [0_u8; N];
    let staged = Wiped(&mut buf[..len]);
    fill(staged.0);
    f(staged.0);
}

/// Branchless RFC 9110 field-value byte check (visible ASCII, SP, HTAB, obs-text; no CTL/DEL), the
/// SDK's `http1::is_field_value` rule.
pub(crate) fn is_legal_header_value(s: &str) -> bool {
    s.bytes().fold(true, |legal, b| {
        legal & ((b >= 0x20 && b != 0x7F) || b == b'\t')
    })
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn ends_with_ows(s: &str) -> bool {
    s.as_bytes().last().is_some_and(|&b| is_ows(b))
}

fn has_edge_ows(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(|&b| is_ows(b)) || bytes.last().is_some_and(|&b| is_ows(b))
}

struct Wiped<'a>(&'a mut [u8]);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        self.0.fill(0);
        zeroize::optimization_barrier(&*self.0);
    }
}

#[cfg(test)]
#[path = "tests/present_tests.rs"]
mod tests;
