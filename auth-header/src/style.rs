// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STYLES AND THEIR BINDINGS: an instance binds one style to its settings (`crate::opening::open_binding`); the
//! per-request `outbound` call presents through the binding ([`Binding`]) in either credential mode: the
//! operator's own credential ([`Binding::present_own`], read through custody on each call), or the
//! caller's verified credential ([`Binding::present_passthrough`]).

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use crate::present::{Mode, Pick, Presentation, StaticScheme, BEARER_HEADER};

/// `authorization: Bearer <credential>`.
pub const BEARER: &str = "bearer";
/// The credential in a custom header (`api-key` unless settings name another).
pub const API_KEY: &str = "api-key";
/// The credential in `x-goog-api-key`.
pub const X_GOOG_API_KEY: &str = "x-goog-api-key";
/// The credential as a QUERY PARAMETER on the request target (`?key=<credential>` unless
/// settings name another `param`), never a header.
pub const QUERY_KEY: &str = "query-key";
/// The query parameter [`QUERY_KEY`] presents under when the settings name none.
pub const QUERY_KEY_DEFAULT_PARAM: &str = "key";

/// The keys the kernel writes into every style's settings beside the dialect's (busbar
/// provider configuration): accepted by every style and ignored here.
pub(crate) const PROVIDER_KEYS: &[&str] = &["token_url", "token_uri", "scope", "subject"];
/// Refusal and diagnostic text is worded in the cold sibling (LR-157).
pub(crate) use crate::cold::formatted;

/// One finding that refuses a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The operator's own credential, read through custody on a call, is invalid.
    Credential(Cow<'static, str>),
    /// The settings are invalid (config refused, R_CONFIG).
    Settings(Cow<'static, str>),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Credential(t) => write!(f, "credential: {t}"),
            Refusal::Settings(t) => write!(f, "settings: {t}"),
        }
    }
}

impl Refusal {
    /// The line the refusal answers.
    pub fn line(&self) -> String {
        formatted(format_args!("{self}"))
    }
}

/// A settings finding worded by `args`.
pub(crate) fn settings_refusal(args: fmt::Arguments<'_>) -> Refusal {
    Refusal::Settings(Cow::Owned(formatted(args)))
}

/// A credential a binding could not present for bytes invalid in a header value, as the
/// diagnostic it raises. `S` is the text it names: borrowed (`&str`) where it is raised, owned
/// (`String`) where one is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note<S = String> {
    /// A static header omitted for invalid bytes (`diag::APIKEY_INVALID_BYTES`),
    /// naming the header.
    Header(S),
    /// A bearer omitted for invalid bytes (`diag::AUTH_INVALID_HEADER_BYTES`),
    /// naming the protocol.
    Bearer(S),
    /// A credential-family table's credential omitted for invalid bytes, naming the protocol, then
    /// the header.
    Family(S, S),
    /// A query-parameter credential ([`QUERY_KEY`]) omitted for invalid bytes, naming the
    /// parameter. It raises the same error number as [`Note::Header`] (whose text
    /// is about an omitted api-key credential); the line says `param=` where that one says
    /// `header=`.
    Query(S),
}

#[cfg(test)]
impl<S: AsRef<str>> Note<S> {
    /// The names the note carries, as `(header or parameter, protocol)`: a bearer's header is
    /// [`BEARER_HEADER`]; the protocol is empty where the note names none.
    pub fn names(&self) -> (&str, &str) {
        match self {
            Note::Header(h) | Note::Query(h) => (h.as_ref(), ""),
            Note::Bearer(p) => (BEARER_HEADER, p.as_ref()),
            Note::Family(p, h) => (h.as_ref(), p.as_ref()),
        }
    }
}

/// Why a credential presented nothing: the reason a note's line gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// The credential holds a byte no header value may carry (1.5.5's reason).
    InvalidByte,
    /// A caller's credential is not valid UTF-8.
    NotUtf8,
}

impl Cause {
    /// This cause's line in a [`NoteLines`] pair.
    fn index(self) -> usize {
        match self {
            Cause::InvalidByte => 0,
            Cause::NotUtf8 => 1,
        }
    }
}

/// One diagnostic line a binding raises: its declared error number and its text, worded once when
/// the binding opened (`opening.rs`) and shared by every request that raises it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteLine {
    /// The error number (`diag::*`).
    pub(crate) number: u16,
    /// The line, naming the field and protocol and never a credential byte.
    pub(crate) text: Arc<str>,
}

/// Every line a binding can raise, one per [`Cause`] for each presentation a credential may select:
/// a credential-family row, or a mode's default.
pub(crate) struct NoteLines {
    /// By credential-family row, in table order.
    pub(crate) families: Vec<[NoteLine; 2]>,
    /// The own credential's default presentation.
    pub(crate) own: [NoteLine; 2],
    /// A caller credential's default presentation.
    pub(crate) passthrough: [NoteLine; 2],
}

/// The note a credential that `p` could not present raises: named by `p`'s header (or the bearer
/// header, or the query parameter) and the binding's protocol.
pub(crate) fn note_for<'a>(
    p: &'a Presentation,
    query: bool,
    families: bool,
    protocol: &'a str,
) -> Note<&'a str> {
    let field_name = p.header.as_deref().unwrap_or(BEARER_HEADER);
    if query {
        Note::Query(field_name)
    } else if families {
        Note::Family(protocol, field_name)
    } else if p.header.is_some() {
        Note::Header(field_name)
    } else {
        Note::Bearer(protocol)
    }
}

/// One bound style: the scheme, the protocol its notes name and their lines. It holds no credential:
/// the own credential is read through custody on every call, the caller's is lent with the call.
pub struct Binding {
    scheme: StaticScheme,
    query: bool,
    protocol: String,
    lines: NoteLines,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding")
            .field("query", &self.query)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl Binding {
    /// A binding of `scheme`, its lines worded at open (`crate::opening::open_binding`).
    pub(crate) fn new(
        scheme: StaticScheme,
        query: bool,
        protocol: String,
        lines: NoteLines,
    ) -> Self {
        Self {
            scheme,
            query,
            protocol,
            lines,
        }
    }

    /// Whether this binding's fields are query parameters ([`QUERY_KEY`]), not headers.
    pub fn query(&self) -> bool {
        self.query
    }

    /// Present the operator's own `credential` by reference — [`Mode::Own`], the per-request path:
    /// `emit(name, value)` once, or never (a blank credential, or one that cannot be presented).
    /// Answers whether it emitted.
    pub fn present_own(&self, credential: &str, emit: impl FnOnce(&str, &[u8])) -> bool {
        self.scheme.present_with(credential, Mode::Own, emit)
    }

    /// The presentation an own `credential` that presents nothing selected: none for a blank
    /// credential (keyless is not a fault) or one that presents.
    fn own_pick(&self, credential: &str) -> Option<Pick> {
        (!self.scheme.empty_after_trim(credential, Mode::Own)
            && !self.scheme.present_with(credential, Mode::Own, |_, _| {}))
        .then(|| self.scheme.pick(credential))
    }

    /// The line the own `credential` raises on EACH request it presents nothing for, worded at
    /// open: none for a blank credential (keyless is not a fault) or one that presents.
    pub(crate) fn own_line(&self, credential: &str, cause: Cause) -> Option<&NoteLine> {
        self.own_pick(credential)
            .map(|pick| self.line(pick, Mode::Own, cause))
    }

    /// The note the own `credential` raises on EACH request it presents nothing for: none for a blank
    /// credential (keyless is not a fault) or one that presents.
    #[cfg(test)]
    pub fn own_note(&self, credential: &str) -> Option<Note<&str>> {
        self.own_pick(credential)
            .map(|pick| self.note(pick, Mode::Own))
    }

    /// Present a caller's `credential` by reference — [`Mode::Passthrough`], the per-request path:
    /// `emit(name, value)` once, or never (no credential, or one that cannot be presented).
    /// Answers whether it emitted.
    pub fn present_passthrough(&self, credential: &str, emit: impl FnOnce(&str, &[u8])) -> bool {
        !credential.is_empty()
            && self
                .scheme
                .present_with(credential, Mode::Passthrough, emit)
    }

    /// The presentation a caller's `credential` that presented nothing selected; none for an empty
    /// one (no credential, nothing to report).
    fn passthrough_pick(&self, credential: &str) -> Option<Pick> {
        (!self.scheme.empty_after_trim(credential, Mode::Passthrough))
            .then(|| self.scheme.pick(credential))
    }

    /// The line for a caller's `credential` that [`Self::present_passthrough`] presented as
    /// nothing, worded at open; none for an empty one.
    pub(crate) fn passthrough_line(&self, credential: &str, cause: Cause) -> Option<&NoteLine> {
        self.passthrough_pick(credential)
            .map(|pick| self.line(pick, Mode::Passthrough, cause))
    }

    /// The note for a caller's `credential` that [`Self::present_passthrough`] presented as
    /// nothing; none for an empty one (no credential, nothing to report). It names the binding's
    /// own header and protocol by reference.
    #[cfg(test)]
    pub fn passthrough_note(&self, credential: &str) -> Option<Note<&str>> {
        self.passthrough_pick(credential)
            .map(|pick| self.note(pick, Mode::Passthrough))
    }

    /// The line a [`Pick`] raises for `cause`: its family row's, else the mode's default.
    fn line(&self, pick: Pick, mode: Mode, cause: Cause) -> &NoteLine {
        let row = match pick {
            Pick::Family(row) => self.lines.families.get(row),
            Pick::Default => None,
        };
        let pair = row.unwrap_or(match mode {
            Mode::Own => &self.lines.own,
            Mode::Passthrough => &self.lines.passthrough,
        });
        &pair[cause.index()]
    }

    /// The note for a non-empty credential whose selected static presentation could not emit.
    #[cfg(test)]
    fn note(&self, pick: Pick, mode: Mode) -> Note<&str> {
        note_for(
            self.scheme.presentation_of(pick, mode),
            self.query,
            self.scheme.has_families(),
            &self.protocol,
        )
    }
}

/// The open-time judgement, reached from here by the style tests (`super::*`).
#[cfg(test)]
pub(crate) use crate::opening::{blank, field, known_key, object, open_binding};

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
