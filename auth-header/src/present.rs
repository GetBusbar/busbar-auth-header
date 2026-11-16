// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HEADER PRESENTATION: `bearer`, `api-key`, `x-goog-api-key`, and a dialect's credential-family
//! table. The legality rules are this module's own ([`is_legal_header_value`], [`is_header_name_token`]).

use std::fmt;

use foldhash::HashMapExt;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;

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

    /// The credential in `header`, preserving its nonblank bytes. An owned `String` moves in;
    /// only a borrowed name is copied, once, when the binding opens.
    pub fn raw(header: impl Into<String>) -> Self {
        Self {
            header: Some(header.into()),
            trim_start: false,
        }
    }
}

/// One credential-family row (the contract's `CredentialFamily`): a credential starting with
/// `prefix` (leading whitespace trimmed) is presented as `presented`. Its settings form is one flat
/// object: `prefix`, then the [`Presentation`]'s own keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family {
    /// The credential prefix.
    pub prefix: String,
    /// How a credential of the family is presented.
    pub presented: Presentation,
}

impl<'de> Deserialize<'de> for Family {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(FamilyVisitor)
    }
}

/// Reads a family row's flat settings object, field by field.
struct FamilyVisitor;

impl<'de> Visitor<'de> for FamilyVisitor {
    type Value = Family;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct Family")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Family, A::Error> {
        let mut prefix: Option<String> = None;
        let mut header: Option<Option<String>> = None;
        let mut trim_start: Option<bool> = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "prefix" => {
                    if prefix.is_some() {
                        return Err(de::Error::duplicate_field("prefix"));
                    }
                    prefix = Some(map.next_value()?);
                }
                "header" => {
                    if header.is_some() {
                        return Err(de::Error::duplicate_field("header"));
                    }
                    header = Some(map.next_value()?);
                }
                "trim_start" => {
                    if trim_start.is_some() {
                        return Err(de::Error::duplicate_field("trim_start"));
                    }
                    trim_start = Some(map.next_value()?);
                }
                other => {
                    return Err(de::Error::custom(format_args!("unknown field `{other}`")));
                }
            }
        }
        let Some(prefix) = prefix else {
            return Err(de::Error::missing_field("prefix"));
        };
        Ok(Family {
            prefix,
            presented: Presentation {
                header: header.unwrap_or_default(),
                trim_start: trim_start.unwrap_or_default(),
            },
        })
    }
}

/// The mode a credential is presented in: the binding's own, or a forwarded caller credential
/// (the caller's credential, lent as `O_CALLER_CRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The credential the binding was opened with.
    Own,
    /// The caller's verified credential.
    Passthrough,
}

/// Which presentation a credential selects: a credential-family row (by its position), or the
/// mode's own default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// The credential-family row at this position.
    Family(usize),
    /// No row matched: the presentation for the mode.
    Default,
}

/// A static style's whole presentation (the contract's `EgressScheme::Static`): the family table,
/// then the presentation by mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticScheme {
    /// The credential-family table, in precedence order (may be empty).
    families: Vec<Family>,
    /// The rows by the first byte of their prefix, each bucket in table order: a credential tests
    /// only the rows that could match it.
    heads: foldhash::HashMap<u8, Vec<usize>>,
    /// The first row with an empty prefix, which matches every credential.
    wildcard: Option<usize>,
    /// How an own credential that matches no family is presented.
    pub own: Presentation,
    /// How a forwarded caller credential that matches no family is presented.
    pub passthrough: Presentation,
}

impl StaticScheme {
    /// A scheme from its family table (in precedence order) and its two default presentations.
    pub fn new(families: Vec<Family>, own: Presentation, passthrough: Presentation) -> Self {
        let mut heads: foldhash::HashMap<u8, Vec<usize>> = foldhash::HashMap::new();
        let mut wildcard = None;
        for (row, family) in families.iter().enumerate() {
            match family.prefix.as_bytes().first() {
                Some(first) => heads.entry(*first).or_default().push(row),
                None => {
                    if wildcard.is_none() {
                        wildcard = Some(row);
                    }
                }
            }
        }
        Self {
            families,
            heads,
            wildcard,
            own,
            passthrough,
        }
    }

    /// The same presentation whatever the credential or mode.
    pub fn uniform(p: Presentation) -> Self {
        Self::new(Vec::new(), p.clone(), p)
    }

    /// Whether the scheme carries a credential-family table.
    pub fn has_families(&self) -> bool {
        !self.families.is_empty()
    }

    /// Whether the selected presentation trims the credential to nothing. Empty material is an
    /// absent credential, not an invalid one: it presents no field and raises no note.
    pub(crate) fn empty_after_trim(&self, credential: &str, mode: Mode) -> bool {
        let credential = trim_ows(credential);
        credential.is_empty()
            || matches!(
                self.presentation(credential, mode),
                Presentation {
                    header: Some(_),
                    trim_start: true,
                }
            ) && credential.trim_start().is_empty()
    }

    /// The first credential-family row whose prefix the credential (leading whitespace trimmed)
    /// starts with, else the presentation for the mode.
    pub fn pick(&self, credential: &str) -> Pick {
        let trimmed = credential.trim_start();
        let by_head = trimmed
            .as_bytes()
            .first()
            .and_then(|first| self.heads.get(first))
            .and_then(|rows| {
                rows.iter().copied().find(|&row| {
                    self.families
                        .get(row)
                        .is_some_and(|family| trimmed.starts_with(family.prefix.as_str()))
                })
            });
        match (by_head, self.wildcard) {
            (Some(row), Some(wild)) => Pick::Family(row.min(wild)),
            (Some(row), None) | (None, Some(row)) => Pick::Family(row),
            (None, None) => Pick::Default,
        }
    }

    /// The presentation a [`Pick`] names, for `mode`.
    pub fn presentation_of(&self, pick: Pick, mode: Mode) -> &Presentation {
        match pick {
            Pick::Family(row) => self
                .families
                .get(row)
                .map_or_else(|| self.default_for(mode), |family| &family.presented),
            Pick::Default => self.default_for(mode),
        }
    }

    /// How `credential` is presented in `mode`: the first credential-family row whose prefix the
    /// credential (leading whitespace trimmed) starts with, else the presentation for the mode.
    pub fn presentation(&self, credential: &str, mode: Mode) -> &Presentation {
        self.presentation_of(self.pick(credential), mode)
    }

    /// The presentation for `mode` when no family row applies.
    fn default_for(&self, mode: Mode) -> &Presentation {
        match mode {
            Mode::Own => &self.own,
            Mode::Passthrough => &self.passthrough,
        }
    }

    /// Present `credential` in `mode` BY REFERENCE: `emit(name, value)` once, or never when the
    /// credential cannot be presented. Answers whether it emitted.
    pub fn present_with(
        &self,
        credential: &str,
        mode: Mode,
        emit: impl FnOnce(&str, &[u8]),
    ) -> bool {
        if trim_ows(credential).is_empty() {
            return false;
        }
        match self.presentation(credential, mode) {
            Presentation {
                header: Some(header),
                trim_start,
            } => {
                let key = if *trim_start {
                    credential.trim_start()
                } else {
                    credential
                };
                if key.is_empty() || !is_legal_header_value(key) {
                    return false;
                }
                emit(header.as_str(), key.as_bytes());
                true
            }
            Presentation { header: None, .. } => {
                if !is_legal_header_value(credential) {
                    return false;
                }
                with_bearer(credential, |value| emit(BEARER_HEADER, value));
                true
            }
        }
    }
}

/// `s` with its leading and trailing optional whitespace (SP and HTAB, RFC 9110 §5.6.3) removed:
/// empty for a blank credential, which presents no field.
pub(crate) fn trim_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// The longest bearer value [`StaticScheme::present_with`] stages on the stack: an API key fits;
/// a longer bearer (a JWT) takes one exact-size heap buffer rather than a 1 KiB zeroed probe per
/// call (LR-116).
pub const STACK_VALUE: usize = 512;

/// The header a bearer presents in.
pub(crate) const BEARER_HEADER: &str = "authorization";

/// The bearer scheme's prefix (`Authorization: Bearer <key>`).
const BEARER_PREFIX: &[u8] = b"Bearer ";

/// Run `f` over `Bearer <key>`, staged on the stack when it
/// fits [`STACK_VALUE`], else in a heap buffer; either is wiped when it drops. Only the staged
/// prefix of the stack buffer ever holds credential bytes, so only that prefix is wiped: a whole
/// [`STACK_VALUE`] volatile wipe per request would cost more than the presentation itself.
fn with_bearer(key: &str, f: impl FnOnce(&[u8])) {
    let len = BEARER_PREFIX.len() + key.len();
    if len <= STACK_VALUE {
        let mut buf = [0_u8; STACK_VALUE];
        let staged = Wiped(&mut buf[..len]);
        staged.0[..BEARER_PREFIX.len()].copy_from_slice(BEARER_PREFIX);
        staged.0[BEARER_PREFIX.len()..].copy_from_slice(key.as_bytes());
        f(staged.0);
    } else {
        let mut value = WipedVec(vec![0_u8; len]);
        value.0[..BEARER_PREFIX.len()].copy_from_slice(BEARER_PREFIX);
        value.0[BEARER_PREFIX.len()..].copy_from_slice(key.as_bytes());
        f(&value.0);
    }
}

/// An owned buffer, wiped when it drops: a bearer longer than [`STACK_VALUE`], and a lossy copy of a
/// caller credential. Built at its final size and never grown, so no stale copy is left behind.
pub(crate) struct WipedVec(pub(crate) Vec<u8>);

impl Drop for WipedVec {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&*self.0);
    }
}

/// Whether `s` is a legal header value: byte for byte the rule `HeaderValue::from_str` applies
/// (visible ASCII, obs-text and HTAB; no control byte and no DEL).
pub(crate) fn is_legal_header_value(s: &str) -> bool {
    s.bytes().all(|b| (b >= 0x20 && b != 0x7F) || b == b'\t')
}

/// Whether `name` is an RFC 9110 `token` (one or more `tchar`): the only shape a header field name
/// (or a query parameter name this plugin presents) may take.
pub(crate) fn is_header_name_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// A staged stack slice, wiped when it drops (also on unwind out of the caller's closure).
struct Wiped<'a>(&'a mut [u8]);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        // A plain fill, kept by black_box: only the staged prefix ever held credential bytes.
        self.0.fill(0);
        std::hint::black_box(&*self.0);
    }
}

#[cfg(test)]
#[path = "tests/present_tests.rs"]
mod tests;
