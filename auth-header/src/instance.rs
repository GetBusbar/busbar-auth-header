// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound binding instance holding the bound style and secret handle (never cached secret bytes).

use busbar_plugin_sdk::count::Count;
use busbar_plugin_sdk::typed::auth::{
    Auth, DescribeAuth, Facts, Input, Methods, Outbound, OutboundIn, Style,
};
use busbar_plugin_sdk::typed::{
    refused, Ctx, Describe, Endpoints, Fail, Full, Plugin, SecretHandle, Settled,
};
use serde::de::Error as _;
use serde::Deserialize;

use crate::cold::Cause;
use crate::opening::{self, Obj};
use crate::present::{self, Binding, Mode, Presentation, Presented, BEARER_HEADER, BEARER_PREFIX};

pub(crate) const STYLES: [&str; 4] = [
    present::BEARER,
    present::API_KEY,
    present::QUERY_KEY,
    present::BASIC,
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config<'a> {
    style: String,
    #[serde(default, deserialize_with = "present_value")]
    credential: Option<Obj<SecretRef>>,
    #[serde(default, borrow, deserialize_with = "present_value")]
    settings: Option<&'a serde_json::value::RawValue>,
}

/// Reject explicit `null` for optional fields so only omission means absent.
fn present_value<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRef {
    #[serde(rename = "$secret", deserialize_with = "secret_number")]
    n: u32,
}

/// Parse exact integer tokens from raw JSON so fractional values cannot round via f64.
fn secret_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let raw = <&serde_json::value::RawValue>::deserialize(d)?;
    let n = Count::parse(raw.get())
        .and_then(Count::whole_u64)
        .map_err(D::Error::custom)?;
    u32::try_from(n).map_err(D::Error::custom)
}

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Own(&'a [u8]),
    Caller {
        /// Inbound header carrying the verified caller credential.
        header: &'a str,
        value: &'a [u8],
    },
}

/// Strip `Bearer ` (case-insensitively) from `authorization` headers; also returns the original
/// slice when it already carries exact `Bearer ` for zero-copy forwarding.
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

pub(crate) enum Put<'a> {
    Header(&'a str, &'a [u8]),
    Query(&'a str, &'a [u8]),
    CacheS(u64),
}

/// Account for 16-byte record framing, 8-byte alignment, and the trailing 24-byte cache fact.
fn reply_size(name_len: usize, value_len: usize) -> Result<usize, Full> {
    name_len
        .checked_add(value_len)
        .and_then(|len| len.checked_next_multiple_of(8))
        .and_then(|padded| padded.checked_add(16 + 24))
        .ok_or(Full)
}

pub(crate) type Raised<'a> = Option<(&'a Presentation, Cause)>;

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

/// Emit the credential header/query parameter and `cache_s(0)`, failing closed (`R_CONFIG` for own,
/// `R_BAD_CREDENTIAL` for caller) on non-UTF-8 or illegal bytes.
pub(crate) fn answer<'a>(
    binding: &'a Binding,
    source: Source<'_>,
    mut put: impl FnMut(Put<'_>) -> Result<(), Full>,
) -> Result<(), AnswerError<'a>> {
    let (token, mode, canonical_bearer) = match source {
        Source::Own(bytes) => (bytes, Mode::Own, None),
        Source::Caller { header, value } => {
            let (token, canonical_bearer) = caller_token(header, value);
            (token, Mode::Passthrough, canonical_bearer)
        }
    };
    let credential = std::str::from_utf8(token).map_err(|_| {
        // Only family selection needs the valid prefix to name the diagnostic's field.
        let lead = if binding.families.is_empty() {
            ""
        } else {
            token.utf8_chunks().next().map_or("", |chunk| chunk.valid())
        };
        let (presentation, _) = binding.presentation(lead, mode);
        let fail = match mode {
            Mode::Own => {
                Fail::refused_because(refused::R_CONFIG, "credential: the credential is not UTF-8")
            }
            Mode::Passthrough => Fail::refused_because(
                refused::R_BAD_CREDENTIAL,
                "credential: the caller credential is not UTF-8",
            ),
        };
        AnswerError {
            fail,
            raised: Some((presentation, Cause::NotUtf8)),
        }
    })?;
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

#[derive(Debug)]
pub struct Header {
    pub(crate) binding: Binding,
    secret: Option<SecretHandle>,
    canonical: Option<String>,
}

impl Header {
    /// Parse and validate `{style, credential, settings}`, retaining a canonical config for `settled`
    /// when legacy `protocol` is stripped.
    pub(crate) fn from_config(bytes: &[u8]) -> Result<Self, Fail> {
        let Obj(config): Obj<Config<'_>> = serde_json::from_slice(bytes).map_err(|e| {
            Fail::refused_format(
                refused::R_CONFIG,
                format_args!("config: {}", opening::decode_words(&e)),
            )
        })?;
        let settings = config.settings.map(|value| value.get().as_bytes());
        let opened = opening::open_binding(&config.style, settings)
            .map_err(|lines| Fail::refused_because(refused::R_CONFIG, lines))?;
        let secret = match config.credential {
            Some(Obj(c)) if (1..=65535).contains(&c.n) => Some(c.n),
            Some(Obj(c)) => {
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

    async fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let mut put = |put: Put<'_>| match put {
            Put::Header(name, value) => {
                out.reserve(reply_size(name.len(), value.len())?);
                out.header(name, value)
            }
            Put::Query(name, value) => {
                out.reserve(reply_size(name.len(), value.len())?);
                out.query(name, value)
            }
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
