// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One instance is one outbound binding (IF §12.18): `{style, credential: {"$secret": n}, settings}`.
//! The instance keeps the bound style and the credential's HANDLE, never the credential: the own
//! credential is read through custody on every call (a rotation applies at once), so the instance
//! holds no secret, no cache and no waker. A header binding never mints and never waits on anything
//! but that one read.

use busbar_plugin_sdk::typed::auth::{
    Auth, DescribeAuth, Facts, Input, Methods, Outbound, OutboundIn, Style,
};
use busbar_plugin_sdk::typed::{
    refused, Ctx, Describe, Endpoints, Fail, Full, Plugin, SecretHandle, Settled,
};
use serde::Deserialize;

use crate::cold::Cause;
use crate::opening;
use crate::present::{self, Binding, Mode, Presentation, Presented, BEARER_HEADER, BEARER_PREFIX};

/// The four styles this plugin implements: the core vocabulary's `bearer` and `api-key`, plus
/// `query-key` and `basic`.
pub(crate) const STYLES: [&str; 4] = [
    present::BEARER,
    present::API_KEY,
    present::QUERY_KEY,
    present::BASIC,
];

/// The instance's config as core bound it: the style, the credential's secret handle (absent for a
/// binding that only forwards the caller's credential) and the style's settings. Unknown keys are
/// refused by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config<'a> {
    style: String,
    #[serde(default, deserialize_with = "present_value")]
    credential: Option<SecretRef>,
    /// The settings' own JSON text, borrowed from the config (no re-serialised copy): the style
    /// judges it.
    #[serde(default, borrow, deserialize_with = "present_value")]
    settings: Option<sonic_rs::LazyValue<'a>>,
}

/// A field that is written is decoded as written: only omission means absent, so an explicit
/// `null` is refused (as the schema refuses it) rather than read as `None`.
fn present_value<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// `{"$secret": n}`, the position core wrote for the credential (IF §6.3, §12.7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRef {
    #[serde(rename = "$secret")]
    n: u32,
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

/// The credential inside the lent value: an `authorization` value loses its `Bearer ` scheme word,
/// any other header's value is the credential as it came. Also returns the borrowed original value
/// when `header` is `authorization` and its prefix is already the canonical `Bearer ` spelling.
fn caller_token<'a>(header: &str, value: &'a [u8]) -> (&'a [u8], Option<&'a [u8]>) {
    if header.eq_ignore_ascii_case(BEARER_HEADER) {
        if let Some((scheme, token)) = value.split_at_checked(BEARER_PREFIX.len()) {
            if scheme == BEARER_PREFIX {
                return (token, Some(value));
            }
            if scheme.eq_ignore_ascii_case(BEARER_PREFIX) {
                return (token, None);
            }
        }
    }
    (value, None)
}

/// What an answer puts, in order: the one field the credential presents (a header, or for `query-key` a query
/// parameter), then the cache fact. The instance writes each to the typed `Outbound`; a test collects them.
pub(crate) enum Put<'a> {
    Header(&'a str, &'a [u8]),
    Query(&'a str, &'a [u8]),
    CacheS(u64),
}

/// The presentation that could not present the credential (with why), if any: the caller logs its diagnostic.
pub(crate) type Raised<'a> = Option<(&'a Presentation, Cause)>;

/// Why [`answer`] failed: the refusal returned to core, plus the diagnostic to log before
/// returning it when the failure came from an unpresentable credential.
#[derive(Debug)]
pub(crate) struct AnswerError<'a> {
    pub(crate) fail: Fail,
    pub(crate) raised: Raised<'a>,
}

impl From<Fail> for AnswerError<'_> {
    fn from(fail: Fail) -> Self {
        Self { fail, raised: None }
    }
}

impl From<Full> for AnswerError<'_> {
    fn from(full: Full) -> Self {
        Self {
            fail: Fail::from(full),
            raised: None,
        }
    }
}

/// The whole `outbound` answer for one call: the field the credential presents (none for a keyless
/// binding or a blank credential), a header or, for `query-key`, a query parameter, then
/// `F_CACHE_S = 0`. Every style here is `STYLE_PER_REQUEST`, so core never caches the value and
/// ignores the fact; the answer still states it.
///
/// # Errors
///
/// REFUSED `R_CONFIG` when an own credential is not UTF-8 or contains illegal HTTP header/query
/// bytes (fail closed rather than forwarding unauthenticated); REFUSED `R_BAD_CREDENTIAL` when a
/// caller credential is not UTF-8 or contains illegal bytes; `Full` converted when the answer
/// passes the reply's limit.
pub(crate) fn answer<'a>(
    binding: &'a Binding,
    source: Source<'_>,
    mut put: impl FnMut(Put<'_>) -> Result<(), Full>,
) -> Result<(), AnswerError<'a>> {
    let (credential, mode, canonical_bearer) = match source {
        Source::Own(bytes) => match std::str::from_utf8(bytes) {
            Ok(credential) => (credential, Mode::Own, None),
            Err(_) => {
                let lead = bytes.utf8_chunks().next().map_or("", |chunk| chunk.valid());
                let (presentation, _) = binding.presentation(lead, Mode::Own);
                return Err(AnswerError {
                    fail: Fail::refused_because(
                        refused::R_CONFIG,
                        "credential: the credential is not UTF-8",
                    ),
                    raised: Some((presentation, Cause::NotUtf8)),
                });
            }
        },
        Source::Caller { header, value } => {
            let (token, canonical_bearer) = caller_token(header, value);
            match std::str::from_utf8(token) {
                Ok(credential) => (credential, Mode::Passthrough, canonical_bearer),
                Err(_) => {
                    // Its valid lead selects the family row, as its whole text would: no copy of
                    // the credential is made to word a diagnostic.
                    let lead = token.utf8_chunks().next().map_or("", |chunk| chunk.valid());
                    let (presentation, _) = binding.presentation(lead, Mode::Passthrough);
                    return Err(AnswerError {
                        fail: Fail::refused_because(
                            refused::R_BAD_CREDENTIAL,
                            "credential: the caller credential is not UTF-8",
                        ),
                        raised: Some((presentation, Cause::NotUtf8)),
                    });
                }
            }
        }
    };
    let mut written = Ok(());
    let presented =
        binding.present_with_bearer(credential, mode, canonical_bearer, |name, value| {
            written = put(if binding.query {
                Put::Query(name, value)
            } else {
                Put::Header(name, value)
            });
        });
    written?;
    match presented {
        Presented::Unpresentable(presentation) => {
            // The refusal names the field the credential rides in, as its diagnostic does.
            let fail = match (mode, binding.query) {
                (Mode::Own, false) => Fail::refused_because(
                    refused::R_CONFIG,
                    "credential: the credential contains invalid header bytes",
                ),
                (Mode::Own, true) => Fail::refused_because(
                    refused::R_CONFIG,
                    "credential: the credential contains invalid query parameter bytes",
                ),
                (Mode::Passthrough, false) => Fail::refused_because(
                    refused::R_BAD_CREDENTIAL,
                    "credential: the caller credential contains invalid header bytes",
                ),
                (Mode::Passthrough, true) => Fail::refused_because(
                    refused::R_BAD_CREDENTIAL,
                    "credential: the caller credential contains invalid query parameter bytes",
                ),
            };
            Err(AnswerError {
                fail,
                raised: Some((presentation, Cause::InvalidByte)),
            })
        }
        Presented::Sent | Presented::Absent => {
            put(Put::CacheS(0))?;
            Ok(())
        }
    }
}

/// One plugin instance: one bound style and the credential's handle, and, when `open` converted a
/// 1.5.5 bag, the canonical config `settled` hands back.
#[derive(Debug)]
pub struct Header {
    pub(crate) binding: Binding,
    secret: Option<SecretHandle>,
    /// The canonical config, when the conversion dropped anything.
    canonical: Option<String>,
}

impl Header {
    /// Judge a config and build the instance. The same judgement serves `check` (DRY_RUN) and
    /// `open`; there is no I/O in it. The one older shape it converts is a 1.5.5 settings bag
    /// holding `protocol`: the key is dropped and the canonical config
    /// kept for `settled`.
    ///
    /// # Errors
    ///
    /// REFUSED R_CONFIG: for malformed JSON or the wrong `{style, credential, settings}` shape,
    /// the decoder's error class or a missing or unknown field name. For settings the style
    /// refuses, the refusal carries their `settings:` lines.
    pub(crate) fn from_config(bytes: &[u8]) -> Result<Self, Fail> {
        let config: Config<'_> = sonic_rs::from_slice(bytes).map_err(|e| {
            Fail::refused_format(
                refused::R_CONFIG,
                format_args!("config: {}", opening::decode_words(&e)),
            )
        })?;
        let settings = config
            .settings
            .as_ref()
            .map(|value| value.as_raw_str().as_bytes());
        let opened = opening::open_binding(&config.style, settings)
            .map_err(|lines| Fail::refused_because(refused::R_CONFIG, lines))?;
        let secret = match config.credential {
            Some(c) if (1..=65535).contains(&c.n) => Some(c.n),
            Some(c) => {
                return Err(Fail::refused_format(
                    refused::R_CONFIG,
                    format_args!(
                        "config: credential.$secret {} is out of range (expected 1..=65535)",
                        c.n
                    ),
                ));
            }
            None => None,
        };
        let mut header = Self {
            binding: opened.binding,
            secret: secret.map(SecretHandle),
            canonical: None,
        };
        if let Some(settings) = &opened.settled {
            opening::canonical_config(
                header.canonical.get_or_insert_default(),
                &config.style,
                secret,
                settings,
            );
        }
        Ok(header)
    }
}

impl Plugin for Header {
    const SCHEMA: &'static str = crate::SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let header = Self::from_config(settings)?;
        if header.canonical.is_some() {
            opening::report_dropped(cx.services());
        }
        Ok(header)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(config) => out.config(config.as_bytes()),
            None => Ok(()),
        }
    }

    /// Judge the config only. This plugin names no endpoint: it never opens or fetches anything.
    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Self::from_config(settings).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path("/credential").errors(crate::ERRORS);
        for style in STYLES {
            d.outbound_style(style)
                .style_flags(style, Style::PER_REQUEST);
        }
    }
}

impl Auth for Header {
    const METHODS: Methods = Methods::OUTBOUND;
    const FACTS: Facts = Facts::PASSTHROUGH;

    /// The one per-request call, both credential modes. A caller's credential lent with the call
    /// is presented as it came; otherwise the own credential is read through custody and
    /// presented. A credential that cannot be presented raises its diagnostic on each request.
    async fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let mut put = |put: Put<'_>| match put {
            Put::Header(name, value) => out.header(name, value),
            Put::Query(name, value) => out.query(name, value),
            Put::CacheS(seconds) => out.cache_s(seconds),
        };
        let lent = req.read(|r| {
            r.caller_credentials().next().map(|line| {
                let source = Source::Caller {
                    header: line.name,
                    value: line.value,
                };
                answer(&self.binding, source, &mut put)
            })
        });
        let answered = match lent {
            Some(lent) => lent,
            None => match self.secret {
                None => answer(&self.binding, Source::Own(&[]), &mut put),
                Some(handle) => {
                    let secret = cx.need(handle).await?;
                    answer(&self.binding, Source::Own(&secret), &mut put)
                }
            },
        };
        if let Err(err) = answered {
            if let Some((presentation, cause)) = err.raised {
                crate::cold::raise(cx.services(), &self.binding, presentation, cause);
            }
            return Err(err.fail);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/kind_only_tests.rs"]
mod kind_only_tests;
