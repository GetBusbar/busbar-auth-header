// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One instance is one outbound binding (IF §12.18): `{style, credential: {"$secret": n}, settings}`.
//! The instance keeps the bound style and the credential's HANDLE, never the credential: the own
//! credential is read through custody on every call (a rotation applies at once), so the instance
//! holds no secret, no cache and no waker. A header binding never mints and never waits on anything
//! but that one read.

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::{self, ChainBytes, SecretHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{
    record_size, settled, FactRec, Full, Out, PairRec, Records, Reply, Writer,
};
use busbar_plugin_abi::{auth, Auth};
use serde::Deserialize;

use crate::cold::Cause;
use crate::opening;
use crate::present::{self, Binding, Mode, Presentation, Presented};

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

/// One call's answer, and the presentation that could not present the credential (with why), if
/// any: the caller logs its diagnostic.
pub(crate) type Answer<'a> = (Reply, Option<(&'a Presentation, Cause)>);

/// The reply for one call, in one allocation of exactly its size: `field` (`(tag, name, value)`) if
/// the credential presents one, then `FACT(F_CACHE_S) = 0`. Every style here is
/// `STYLE_PER_REQUEST`, so core never caches the value and ignores the fact; the answer still
/// states it.
fn reply_of(field: Option<(u16, &str, &[u8])>) -> Result<Reply, Full> {
    let pair = match field {
        Some((_, name, value)) => {
            record_size(size_of::<PairRec>() + name.len() + value.len()).ok_or(Full)?
        }
        None => 0,
    };
    let fact = record_size(size_of::<FactRec>()).ok_or(Full)?;
    let mut reply = Reply::with_capacity(pair + fact);
    if let Some((tag, name, value)) = field {
        reply.put_pair(tag, name, value)?;
    }
    reply.put_fact(auth::F_CACHE_S, 0)?;
    Ok(reply)
}

/// The whole `outbound` answer for one call: the field the credential presents (none for a keyless
/// binding, a blank credential or one no header value may carry), a header (`SET_HEADER`) or, for
/// `query-key`, a query parameter (`SET_QUERY`).
///
/// # Errors
///
/// REFUSED R_CONFIG for an own credential that is not UTF-8; `Full` converted when the answer
/// passes the reply's limit.
pub(crate) fn answer<'a>(binding: &'a Binding, source: Source<'_>) -> Result<Answer<'a>, Fail> {
    let (credential, mode) = match source {
        Source::Own(bytes) => {
            let credential = std::str::from_utf8(bytes).map_err(|_| {
                Fail::refused_because(refused::R_CONFIG, "credential: the credential is not UTF-8")
            })?;
            (credential, Mode::Own)
        }
        Source::Caller { header, value } => {
            let token = caller_token(header, value);
            match std::str::from_utf8(token) {
                Ok(credential) => (credential, Mode::Passthrough),
                Err(_) => {
                    // Its valid lead selects the family row, as its whole text would: no copy of
                    // the credential is made to word a diagnostic.
                    let lead = token.utf8_chunks().next().map_or("", |chunk| chunk.valid());
                    let presentation = binding.presentation(lead, Mode::Passthrough);
                    return Ok((reply_of(None)?, Some((presentation, Cause::NotUtf8))));
                }
            }
        }
    };
    let tag = if binding.query {
        auth::tag::SET_QUERY
    } else {
        auth::tag::SET_HEADER
    };
    let mut written = None;
    let presented = binding.present(credential, mode, |name, value| {
        written = Some(reply_of(Some((tag, name, value))));
    });
    let reply = match written {
        Some(written) => written?,
        None => reply_of(None)?,
    };
    let raised = match presented {
        Presented::Unpresentable(presentation) => Some((presentation, Cause::InvalidByte)),
        Presented::Sent | Presented::Absent => None,
    };
    Ok((reply, raised))
}

/// One plugin instance: one bound style and the credential's handle, and, when `open` converted a
/// 1.5.5 bag, the canonical config `settled` hands back.
#[derive(Debug)]
pub struct Header {
    pub(crate) binding: Binding,
    secret: Option<SecretHandle>,
    /// The 1.5.5 settings keys the conversion dropped (reported once, on `open`).
    dropped: Vec<&'static str>,
    /// The canonical config, when the conversion dropped anything.
    canonical: Option<String>,
}

impl Header {
    /// Judge a config and build the instance. The same judgement serves `check` (DRY_RUN) and
    /// `open`; there is no I/O in it. The one older shape it converts is a 1.5.5 settings bag
    /// holding `protocol` ([`opening::LEGACY_KEYS`]): the key is dropped and the canonical config
    /// kept for `settled`.
    ///
    /// # Errors
    ///
    /// REFUSED R_CONFIG: for a config that is not the `{style, credential, settings}` shape,
    /// serde's words for a missing or unknown key (they name a key, never a value), else the class
    /// only; for settings the style refuses, their `settings:` lines.
    pub(crate) fn from_config(bytes: &[u8]) -> Result<Self, Fail> {
        let config: Config<'_> = sonic_rs::from_slice(bytes).map_err(|e| {
            Fail::refused_format(
                refused::R_CONFIG,
                format_args!("config: {}", opening::data_words(&e)),
            )
        })?;
        let settings = config
            .settings
            .as_ref()
            .map(|value| value.as_raw_str().as_bytes());
        let opened = opening::open_binding(&config.style, settings)
            .map_err(|lines| Fail::refused_because(refused::R_CONFIG, lines))?;
        let canonical = match &opened.settled {
            Some(settings) => {
                let mut canonical = String::new();
                opening::canonical_config(
                    &mut canonical,
                    &config.style,
                    config.credential.as_ref().map(|c| c.n),
                    settings,
                );
                Some(canonical)
            }
            None => None,
        };
        Ok(Self {
            binding: opened.binding,
            secret: config.credential.map(|c| SecretHandle(c.n)),
            dropped: opened.dropped,
            canonical,
        })
    }

    /// The answer for the caller credential core lent with the call (`O_CALLER_CRED`), if it lent
    /// one: it needs no Need.
    fn lent(&self, req: &[u8]) -> Option<Result<Answer<'_>, Fail>> {
        Records::new(req).find_map(|rec| match rec {
            Err(e) => Some(Err(Fail::from(e))),
            Ok(rec) if rec.tag == auth::tag::O_CALLER_CRED => {
                Some(rec.pair().map_err(Fail::from).and_then(|(header, value)| {
                    answer(&self.binding, Source::Caller { header, value })
                }))
            }
            Ok(_) => None,
        })
    }
}

impl Open for Header {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let header = config.with(Self::from_config)?;
        opening::report_dropped(h, &header.dropped);
        Ok(header)
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(config) => settled::config(w, config.as_bytes()),
            None => Ok(()),
        }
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
pub(crate) fn style_parts(style: &str) -> [&[u8]; 2] {
    const MASK: [u8; 8] = auth::STYLE_PER_REQUEST.to_le_bytes();
    [&MASK, style.as_bytes()]
}

impl Auth for Header {
    /// The one per-request call, both credential modes. A caller's credential lent with the call
    /// is presented as it came; otherwise the own credential is read through custody and
    /// presented. A credential that cannot be presented raises its diagnostic on each request.
    async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let (reply, raised) = match req.with(|bytes| self.lent(bytes)) {
            Some(lent) => lent?,
            None => match self.secret {
                None => answer(&self.binding, Source::Own(&[]))?,
                Some(handle) => {
                    let secret = need::need::secret(handle).await?;
                    answer(&self.binding, Source::Own(&secret))?
                }
            },
        };
        if let Some((presentation, cause)) = raised {
            crate::cold::raise(h, &self.binding, presentation, cause);
        }
        Ok(reply)
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/kind_only_tests.rs"]
mod kind_only_tests;
