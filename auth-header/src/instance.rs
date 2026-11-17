// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One instance is one outbound binding (IF §12.18): `{style, credential: {"$secret": n}, settings}`.
//! The instance keeps the bound style and the credential's HANDLE, never the credential: the own
//! credential is read through custody on every call (a rotation applies at once), so the instance
//! holds no secret, no cache and no waker. A header binding never mints and never waits on anything
//! but that one read.

use std::fmt;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::{self, ChainBytes, SecretHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Full, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::{auth, Auth};
use serde::Deserialize;

use crate::style::{self, Binding, Note, Refusal};

/// The four styles this plugin implements: the core vocabulary's `bearer` and `api-key`, plus
/// `x-goog-api-key` and `query-key`.
pub(crate) const STYLES: [&str; 4] = [
    style::BEARER,
    style::API_KEY,
    style::X_GOOG_API_KEY,
    style::QUERY_KEY,
];

/// The error numbers this plugin states (PLUGIN-ERROR-CODES, `Describe::errors`), each the number
/// of a `docs/diagnostics.json` row. 4013 and 7087 were core's retired numbers, raised by this
/// plugin before 1.6.0; it now takes its own (4032, 4033) beside its 4030.
pub(crate) mod diag {
    /// A credential-family table's credential omitted for invalid bytes.
    pub const CREDENTIAL_INVALID_BYTES: u16 = 4030;
    /// A static header, or a query parameter ([`super::Note::Query`]), omitted for invalid bytes
    /// (the named value, `header=` or `param=`, tells the two apart).
    pub const APIKEY_INVALID_BYTES: u16 = 4032;
    /// A bearer omitted for invalid bytes.
    pub const AUTH_INVALID_HEADER_BYTES: u16 = 4033;
}

/// The instance's config as core bound it: the style, the credential's secret handle (absent for a
/// binding that only forwards the caller's credential) and the style's settings. Unknown keys are
/// refused by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config<'a> {
    style: String,
    #[serde(default)]
    credential: Option<SecretRef>,
    /// The settings' own JSON text, borrowed from the config (no re-serialised copy): the style
    /// judges it.
    #[serde(default, borrow)]
    settings: Option<sonic_rs::LazyValue<'a>>,
}

/// `{"$secret": n}`, the position core wrote for the credential (IF §6.3, §12.7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRef {
    #[serde(rename = "$secret")]
    n: u32,
}

/// The refusals' lines, one per line, as the REFUSED R_CONFIG text names the fields.
struct Lines<'a>(&'a [Refusal]);

impl fmt::Display for Lines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, refusal) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{refusal}")?;
        }
        Ok(())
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

/// The diagnostic a note raises for `cause`: its error number, then the message and the line's
/// named values as ` name=value` (names and reasons only, never credential bytes). A caller
/// credential that is not valid UTF-8 says so, in place of 1.5.5's reason (it need hold no control
/// character).
pub(crate) fn note_line<S: AsRef<str>>(n: &Note<S>, cause: Cause) -> (u16, String) {
    let (control, family) = match cause {
        Cause::InvalidByte => ("ASCII control character", "e.g. a trailing newline"),
        Cause::NotUtf8 => ("not valid UTF-8", "not valid UTF-8"),
    };
    // The line is `{head}{what}{tail}{first}{sep}{second}`: the parts differ per note, the words
    // are fixed.
    let (number, head, what, tail, first, sep, second) = match n {
        Note::Header(header) => (
            diag::APIKEY_INVALID_BYTES,
            "egress credential contains invalid header bytes (",
            control,
            "); omitting auth header — upstream will reject with 401 header=",
            header.as_ref(),
            "",
            "",
        ),
        Note::Bearer(protocol) => (
            diag::AUTH_INVALID_HEADER_BYTES,
            "authorization credential contains invalid header bytes (",
            control,
            "); omitting auth header — upstream will reject with 401 protocol=",
            protocol.as_ref(),
            "",
            "",
        ),
        Note::Query(param) => (
            diag::APIKEY_INVALID_BYTES,
            "egress credential contains invalid bytes (",
            control,
            "); omitting the auth query parameter — upstream will reject with 401 param=",
            param.as_ref(),
            "",
            "",
        ),
        Note::Family(protocol, header) => (
            diag::CREDENTIAL_INVALID_BYTES,
            "auth credential contains bytes invalid for an HTTP header value (",
            family,
            "); omitting the credential header — upstream will return 401, check the key configuration protocol=",
            protocol.as_ref(),
            " header=",
            header.as_ref(),
        ),
    };
    (
        number,
        crate::cold::joined(&[head, what, tail, first, sep, second]),
    )
}

/// One diagnostic to log: its declared error number and its text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Raised {
    /// The error number (`diag::*`).
    pub number: u16,
    /// The line, naming the field and protocol and never a credential byte.
    pub text: String,
}

fn raised<S: AsRef<str>>(note: &Note<S>, cause: Cause) -> Raised {
    let (number, text) = note_line(note, cause);
    Raised { number, text }
}

/// Where the credential to present comes from on one call.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// The binding's own credential, as custody resolved it (empty = keyless).
    Own(&'a [u8]),
    /// The caller's verified credential, lent as `O_CALLER_CRED`: the inbound header it came in
    /// and its raw value.
    Caller {
        /// The inbound credential header's name.
        header: &'a str,
        /// The header's raw value.
        value: &'a [u8],
    },
}

/// The bearer scheme a caller's `authorization` value may carry: the credential is the token after
/// it, as the 1.5.5 host lent it.
const BEARER_SCHEME: &[u8] = b"bearer ";

/// The credential inside the lent value: an `authorization` value loses its `Bearer ` scheme word,
/// any other header's value is the credential as it came.
fn caller_token<'a>(header: &str, value: &'a [u8]) -> &'a [u8] {
    if header.eq_ignore_ascii_case("authorization") {
        if let Some((scheme, token)) = value.split_at_checked(BEARER_SCHEME.len()) {
            if scheme.eq_ignore_ascii_case(BEARER_SCHEME) {
                return token;
            }
        }
    }
    value
}

/// `raw` with each invalid sequence replaced by U+FFFD, built at its exact size and wiped on drop:
/// the text a caller's unpresentable credential is judged on (its family prefix, whether it is
/// blank), never shown.
fn lossy(raw: &[u8]) -> SecureVec {
    let size: usize = raw
        .utf8_chunks()
        .map(|chunk| chunk.valid().len() + if chunk.invalid().is_empty() { 0 } else { 3 })
        .sum();
    let mut text = SecureVec::zeroed(size);
    let mut at = 0;
    for chunk in raw.utf8_chunks() {
        let end = at + chunk.valid().len();
        text[at..end].copy_from_slice(chunk.valid().as_bytes());
        at = end;
        if !chunk.invalid().is_empty() {
            let replacement = "\u{FFFD}".as_bytes();
            text[at..at + replacement.len()].copy_from_slice(replacement);
            at += replacement.len();
        }
    }
    text
}

/// One field of the answer: a header (`SET_HEADER`) or, for `query-key`, a query parameter
/// (`SET_QUERY`).
fn put_field(w: &mut impl Writer, query: bool, name: &str, value: &[u8]) -> Result<(), Full> {
    let tag = if query {
        auth::tag::SET_QUERY
    } else {
        auth::tag::SET_HEADER
    };
    w.put_pair(tag, name, value)
}

/// The whole `outbound` answer for one call, over any record writer: the field the credential
/// presents (none for a keyless binding, a blank credential or one no header value may carry), then
/// `FACT(F_CACHE_S) = 0`. Every style here is `STYLE_PER_REQUEST`, so core never caches the value
/// and ignores the fact; the answer still states it. The raised diagnostic, if any, is for the
/// caller to log.
///
/// # Errors
///
/// REFUSED R_CONFIG for an own credential that is not UTF-8; `Full` converted when the writer is
/// full.
pub(crate) fn answer(
    binding: &Binding,
    source: Source<'_>,
    w: &mut impl Writer,
) -> Result<Option<Raised>, Fail> {
    let query = binding.query();
    let mut written: Result<(), Full> = Ok(());
    let mut diagnostic = None;
    match source {
        Source::Own(bytes) => {
            let credential = std::str::from_utf8(bytes).map_err(|_| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    Refusal::Credential("the credential is not UTF-8".into()).line(),
                )
            })?;
            let presented = binding.present_own(credential, |field, bytes| {
                written = put_field(w, query, field, bytes);
            });
            if !presented {
                diagnostic = binding
                    .own_note(credential)
                    .map(|note| raised(&note, Cause::InvalidByte));
            }
        }
        Source::Caller { header, value } => {
            let token = caller_token(header, value);
            match std::str::from_utf8(token) {
                Ok(credential) => {
                    let presented = binding.present_passthrough(credential, |field, bytes| {
                        written = put_field(w, query, field, bytes);
                    });
                    if !presented {
                        diagnostic = binding
                            .passthrough_note(credential)
                            .map(|note| raised(&note, Cause::InvalidByte));
                    }
                }
                Err(_) => {
                    let text = lossy(token);
                    let credential = std::str::from_utf8(&text).unwrap_or_default();
                    diagnostic = binding
                        .passthrough_note(credential)
                        .map(|note| raised(&note, Cause::NotUtf8));
                }
            }
        }
    }
    written?;
    w.put_fact(auth::F_CACHE_S, 0)?;
    Ok(diagnostic)
}

/// The refusal text of a config that is not the `{style, credential, settings}` shape: serde's words
/// for a missing or unknown key (they name a key, never a value), else the class only.
fn config_refusal(e: &sonic_rs::Error) -> Fail {
    Fail::refused_format(
        refused::R_CONFIG,
        format_args!("config: {}", style::data_words(e)),
    )
}

/// One plugin instance: one bound style and the credential's handle.
#[derive(Debug)]
pub struct Header {
    pub(crate) binding: Binding,
    secret: Option<SecretHandle>,
}

impl Header {
    /// Judge a config and build the instance. The same judgement serves `check` (DRY_RUN) and
    /// `open`; there is no I/O in it and no older shape to convert (a 1.5.5 provider's `auth:`
    /// block became one `{style, credential, settings}` instance in core's config load, §12.10).
    pub(crate) fn from_config(bytes: &[u8]) -> Result<Self, Fail> {
        let config: Config<'_> = sonic_rs::from_slice(bytes).map_err(|e| config_refusal(&e))?;
        let settings = config
            .settings
            .as_ref()
            .map(|value| value.as_raw_str().as_bytes());
        let binding = style::open_binding(&config.style, settings).map_err(|refusals| {
            Fail::refused_format(refused::R_CONFIG, format_args!("{}", Lines(&refusals)))
        })?;
        Ok(Self {
            binding,
            secret: config.credential.map(|c| SecretHandle(c.n)),
        })
    }

    /// Log what an answer raised, in this call's log.
    fn raise(h: &Host, raised: Option<Raised>) {
        if let Some(raised) = raised {
            crate::cold::diag(h, raised.number, &raised.text);
        }
    }

    /// The call's lent caller credential, if core lent one: present it at once (it needs no Need),
    /// else `None`.
    fn passthrough(&self, h: &Host, req: &[u8]) -> Option<Result<Reply, Fail>> {
        for next in Records::new(req) {
            let rec = match next {
                Ok(rec) => rec,
                Err(e) => return Some(Err(Fail::from(e))),
            };
            if rec.tag != auth::tag::O_CALLER_CRED {
                continue;
            }
            return Some(match rec.pair() {
                Ok((header, value)) => {
                    let mut reply = Reply::new();
                    answer(&self.binding, Source::Caller { header, value }, &mut reply).map(
                        |raised| {
                            Self::raise(h, raised);
                            reply
                        },
                    )
                }
                Err(e) => Err(Fail::from(e)),
            });
        }
        None
    }
}

impl Open for Header {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(Self::from_config)
    }

    /// Judge the config only. This plugin names no endpoint: it never opens or fetches anything.
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Self::from_config(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_OUTBOUND)
            .facts(auth::FB_PASSTHROUGH)
            .schema(crate::SETTINGS_SCHEMA)
            .secret_path("/credential")
            .errors(crate::ERRORS);
        for style in STYLES {
            d.item_text(auth::tag::D_OUTBOUND_STYLE, style);
            d.item_parts(auth::tag::D_STYLE_FLAGS, &style_parts(style));
        }
    }
}

/// The body of one `D_STYLE_FLAGS` item, borrowed: `MaskRec { mask }` (little-endian `u64`), then the
/// style word, written by the describe as two parts with no assembled copy. Every style here is
/// bound to one request's header, read per call through custody, so core never caches or shares it
/// (`STYLE_PER_REQUEST`).
fn style_parts(style: &str) -> [&[u8]; 2] {
    const MASK: [u8; 8] = auth::STYLE_PER_REQUEST.to_le_bytes();
    [&MASK, style.as_bytes()]
}

/// The `D_STYLE_FLAGS` body `style_parts` writes, as one record body (the tests read it back).
#[cfg(test)]
pub(crate) fn style_flags(style: &str) -> Vec<u8> {
    let mut out = Reply::new();
    out.put_parts(auth::tag::D_STYLE_FLAGS, &style_parts(style))
        .expect("style fits");
    Records::new(out.as_bytes())
        .next()
        .expect("one record")
        .expect("a well-formed record")
        .body
        .to_vec()
}

impl Auth for Header {
    /// The one per-request call, both credential modes. A caller's credential lent with the call
    /// is presented as it came; otherwise the own credential is read through custody and
    /// presented. A credential that cannot be presented raises its note on each request.
    async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        if let Some(lent) = req.with(|bytes| self.passthrough(h, bytes)) {
            return lent;
        }
        let mut reply = Reply::new();
        match self.secret {
            None => {
                answer(&self.binding, Source::Own(&[]), &mut reply)?;
            }
            Some(handle) => {
                let secret = need::need::secret(handle).await.map_err(Fail::from)?;
                let bytes: &[u8] = &secret;
                let raised = answer(&self.binding, Source::Own(bytes), &mut reply)?;
                Self::raise(h, raised);
            }
        }
        Ok(reply)
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;
