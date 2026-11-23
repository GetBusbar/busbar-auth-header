// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BINDING-OPEN WORK, outside the request-path marker (LR-157): what runs once when an instance
//! opens, never per request. The settings document is judged and bound to its style
//! ([`open_binding`]). Every refusal names a key and never a value.
//!
//! It is also the conversion of a 1.5.5 settings bag (round 31, on every load path): `protocol`, a
//! label such a bag carried beside the header settings, is no setting of any style and is dropped
//! ([`LEGACY_KEYS`]); the canonical settings are handed back ([`Opened::settled`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::{self, Write};

use busbar_plugin_abi::host::{level, Host, HostExt};
use serde::de::DeserializeOwned;
use sonic_rs::LazyValue;

use crate::present::{
    Binding, Family, Presentation, API_KEY, BASIC, BEARER, QUERY_KEY, QUERY_KEY_DEFAULT_PARAM,
};

/// The keys `api-key` reads.
const RAW_KEYS: &[&str] = &["header", "families", "own", "passthrough"];
/// The keys `bearer` reads (its header is always `authorization`).
const BEARER_KEYS: &[&str] = &["families", "own", "passthrough"];
/// The keys `query-key` reads.
const QUERY_KEYS: &[&str] = &["param"];
/// The keys `basic` reads (its header is always `authorization`, its password the credential).
const BASIC_KEYS: &[&str] = &["user"];
/// The 1.5.5 settings keys no style holds: dropped on open, whatever their value, before the
/// settings are judged.
pub(crate) const LEGACY_KEYS: &[&str] = &["protocol"];

/// One finding that refuses a binding's settings, worded as the `settings:` line it answers.
type Refusal = String;

/// A finding worded by `args`.
fn refusal(args: fmt::Arguments<'_>) -> Refusal {
    format!("settings: {args}")
}

/// What a settings document holds: its keys (sorted, a repeated key keeping its last value), each
/// value left as the JSON text it was written as and read into its type once, when a style asks
/// for it.
type Settings<'a> = BTreeMap<String, LazyValue<'a>>;

/// Whether some style reads `key`, or the 1.5.5 conversion drops it.
#[cfg(test)]
pub(crate) fn known_key(key: &str) -> bool {
    [RAW_KEYS, BEARER_KEYS, QUERY_KEYS, BASIC_KEYS, LEGACY_KEYS]
        .iter()
        .any(|keys| keys.contains(&key))
}

/// The settings object (`{}` when absent).
fn object(settings: Option<&[u8]>) -> Result<Settings<'_>, Refusal> {
    let Some(bytes) = settings.filter(|b| !b.is_empty()) else {
        return Ok(Settings::new());
    };
    sonic_rs::from_slice(bytes).map_err(|e| {
        refusal(format_args!(
            "outbound auth settings {}",
            if e.is_unmatched_type() {
                "must be a JSON object"
            } else {
                "are not JSON: it is not well-formed JSON (the decoder's text is withheld)"
            }
        ))
    })
}

/// A safe decode refusal: the error class, or serde's missing or unknown field message with any
/// control characters escaped. The decoder's input fragment and position are withheld.
#[cold]
pub(crate) fn decode_words(e: &sonic_rs::Error) -> Cow<'static, str> {
    const WRONG_FIELD: &str =
        "a field is missing or has the wrong type (the decoder's text is withheld)";
    if e.is_syntax() || e.is_eof() {
        return Cow::Borrowed("it is not well-formed JSON (the decoder's text is withheld)");
    }

    let mut text = e.to_string();
    if !(text.starts_with("missing field `") || text.starts_with("unknown field `")) {
        return Cow::Borrowed(WRONG_FIELD);
    }

    if e.line() != 0 {
        // A field name can contain position-like text. Match the parser's actual position and
        // its display suffix, starting from the end of the message.
        let position = format!(" at line {} column {}", e.line(), e.column());
        let cut = text
            .rmatch_indices(position.as_str())
            .find_map(|(at, pos)| {
                let tail = &text[at + pos.len()..];
                (tail.is_empty() || tail.starts_with("\n\n\t")).then_some(at)
            });
        let Some(cut) = cut else {
            return Cow::Borrowed(WRONG_FIELD);
        };
        text.truncate(cut);
    }

    let must_escape = |ch: char| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}');
    if !text.chars().any(must_escape) {
        return Cow::Owned(text);
    }
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if must_escape(ch) {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    Cow::Owned(escaped)
}

/// `key`'s value, read as `T`: absent (or null) is `None`.
fn field<T: DeserializeOwned>(m: &Settings<'_>, key: &str) -> Result<Option<T>, Refusal> {
    match m.get(key).map(LazyValue::as_raw_str) {
        None | Some("null") => Ok(None),
        Some(raw) => sonic_rs::from_str(raw).map(Some).map_err(|e| {
            refusal(format_args!(
                "outbound auth setting `{key}` is invalid: {}",
                decode_words(&e)
            ))
        }),
    }
}

/// A string setting: absent (or null) is `None`; present but blank is refused by name.
fn text(m: &Settings<'_>, key: &str) -> Result<Option<String>, Refusal> {
    match field::<String>(m, key)? {
        Some(s) if s.trim().is_empty() => Err(blank(format_args!("{key}"))),
        other => Ok(other),
    }
}

/// The refusal for a blank string setting (`setting`: its name as the operator wrote it).
fn blank(setting: fmt::Arguments<'_>) -> Refusal {
    refusal(format_args!(
        "outbound auth setting `{setting}` must not be blank"
    ))
}

/// Whether `name` is an RFC 9110 `token` (one or more `tchar`): the only shape a header field name
/// (or a query parameter name this plugin presents) may take.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A header name the settings supply (`setting`), judged here as a credential carrier alongside
/// the RFC 9110 token rule: lower-cased, and refused when it names message framing, routing or
/// connection control.
fn header_name(setting: fmt::Arguments<'_>, p: &mut Presentation) -> Result<(), Refusal> {
    let Some(name) = p.header.as_mut() else {
        return Ok(());
    };
    if !is_token(name) {
        return Err(refusal(format_args!(
            "outbound auth setting `{setting}` is not a header name (an RFC 9110 token)"
        )));
    }
    name.make_ascii_lowercase();
    if matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-connection"
    ) {
        return Err(refusal(format_args!(
            "outbound auth setting `{setting}` names an HTTP framing, routing or connection-control field, not a credential carrier"
        )));
    }
    Ok(())
}

/// A presentation the settings supply under `setting`: its header name judged, and a `trim_start`
/// with no `header` refused. `trim_start` applies to a raw header only: a presentation with no
/// `header` is a bearer, which is never trimmed, so it is refused rather than silently ignored.
fn judge(setting: fmt::Arguments<'_>, p: &mut Presentation) -> Result<(), Refusal> {
    header_name(format_args!("{setting}.header"), p)?;
    if p.trim_start && p.header.is_none() {
        return Err(refusal(format_args!(
            "outbound auth setting `{setting}.trim_start` applies only to a raw header: \
             `{setting}` names no `header`, so it presents a bearer"
        )));
    }
    Ok(())
}

/// A bound style, and what its 1.5.5 conversion dropped.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The bound style.
    pub(crate) binding: Binding,
    /// The 1.5.5 keys the settings held and the conversion dropped ([`LEGACY_KEYS`] order).
    pub(crate) dropped: Vec<&'static str>,
    /// The canonical settings object (JSON), when anything was dropped: each remaining value as it
    /// was written. `None`: the settings were canonical.
    pub(crate) settled: Option<String>,
}

/// The settings object without the dropped keys: each key quoted, each value its own JSON text.
fn canonical(m: &Settings<'_>) -> Result<String, Refusal> {
    let mut out = String::from("{");
    for (at, (key, value)) in m.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        let quoted = sonic_rs::to_string(key)
            .map_err(|_| refusal(format_args!("a settings key cannot be written back")))?;
        out.push_str(&quoted);
        out.push(':');
        out.push_str(value.as_raw_str());
    }
    out.push('}');
    Ok(out)
}

/// Write the canonical config `{style, credential?, settings}` into the instance-owned buffer,
/// around the canonical `settings` object
/// ([`Opened::settled`]); `secret` is the credential's secret position. `style` is one of the served
/// style words ([`open_binding`] refuses any other): plain ASCII that needs no JSON escape.
pub(crate) fn canonical_config(out: &mut String, style: &str, secret: Option<u32>, settings: &str) {
    out.push_str("{\"style\":\"");
    out.push_str(style);
    out.push_str("\",");
    if let Some(n) = secret {
        write!(out, "\"credential\":{{\"$secret\":{n}}},")
            .expect("writing to a String cannot fail");
    }
    out.push_str("\"settings\":");
    out.push_str(settings);
    out.push('}');
}

/// One INFO report line per 1.5.5 key the conversion dropped, naming the key and never its value.
pub(crate) fn report_dropped(h: &Host, dropped: &[&str]) {
    for key in dropped {
        h.log(
            level::INFO,
            &format!("settings.{key}: not a setting of any header style; dropped"),
        );
    }
}

/// Bind `style` under `settings`, after the 1.5.5 conversion drops every [`LEGACY_KEYS`] key.
/// Never touches the network and never sees a credential.
///
/// # Errors
///
/// The findings that refuse the binding, one `settings:` line each, in 1.5.5's check order:
/// settings that are not a JSON object, else a style this plugin does not serve, else every key
/// the style does not read, else the first other finding in the settings' values.
pub(crate) fn open_binding(style: &str, settings: Option<&[u8]>) -> Result<Opened, Refusal> {
    let mut m = object(settings)?;
    let keys = match style {
        BEARER => BEARER_KEYS,
        API_KEY => RAW_KEYS,
        QUERY_KEY => QUERY_KEYS,
        BASIC => BASIC_KEYS,
        other => {
            return Err(refusal(format_args!(
                "outbound auth style `{other}` is not served by this plugin"
            )))
        }
    };
    let dropped: Vec<&'static str> = LEGACY_KEYS
        .iter()
        .copied()
        .filter(|key| m.remove(*key).is_some())
        .collect();
    let m = &m;
    let unknown: Vec<Refusal> = m
        .keys()
        .filter(|k| !keys.contains(&k.as_str()))
        .map(|k| refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect();
    if !unknown.is_empty() {
        return Err(unknown.join("\n"));
    }
    let binding = bind(style, m)?;
    let settled = if dropped.is_empty() {
        None
    } else {
        Some(canonical(m)?)
    };
    Ok(Opened {
        binding,
        dropped,
        settled,
    })
}

/// Bind `style` under its judged keys `m`.
fn bind(style: &str, m: &Settings<'_>) -> Result<Binding, Refusal> {
    if style == QUERY_KEY {
        // A query parameter name is an RFC 9110 token free of `&` and `#` (the host percent-encodes
        // the name and the value it appends).
        let param = text(m, "param")?.unwrap_or_else(|| QUERY_KEY_DEFAULT_PARAM.to_owned());
        if !is_token(&param) || param.contains(['&', '#']) {
            return Err(refusal(format_args!(
                "outbound auth setting `param` is not a query parameter name"
            )));
        }
        let presentation = Presentation::raw(param);
        return Ok(indexed(
            Vec::new(),
            presentation.clone(),
            presentation,
            true,
        ));
    }
    if style == BASIC {
        // RFC 7617 §2: the user-id ends at the first colon, so a user holding one cannot be sent.
        let Some(user) = text(m, "user")? else {
            return Err(refusal(format_args!(
                "outbound auth setting `user` is required by style `{BASIC}`"
            )));
        };
        if user.contains(':') {
            return Err(refusal(format_args!(
                "outbound auth setting `user` must not contain `:` (RFC 7617)"
            )));
        }
        // The own credential is the password, presented in `authorization`; a caller's credential
        // forwards as a bearer.
        let mut binding = indexed(
            Vec::new(),
            Presentation::BEARER,
            Presentation::BEARER,
            false,
        );
        binding.user = Some(user);
        return Ok(binding);
    }
    let mut default = if style == BEARER {
        Presentation::BEARER
    } else {
        // A raw style's header is the one the settings name, else the style's own word.
        Presentation::raw(text(m, "header")?.unwrap_or_else(|| style.to_owned()))
    };
    header_name(format_args!("header"), &mut default)?;
    let mut families = field::<Vec<Family>>(m, "families")?.unwrap_or_default();
    for (i, family) in families.iter_mut().enumerate() {
        if family.prefix.trim().is_empty() {
            return Err(blank(format_args!("families[{i}].prefix")));
        }
        // The credential is trimmed of leading whitespace before the prefix test, so a prefix
        // that starts with whitespace could never match: refuse the dead row.
        if family.prefix.starts_with(char::is_whitespace) {
            return Err(refusal(format_args!(
                "outbound auth setting `families[{i}].prefix` must not start with whitespace"
            )));
        }
        judge(format_args!("families[{i}]"), &mut family.presented)?;
    }
    let own = match field::<Presentation>(m, "own")? {
        Some(mut own) => {
            judge(format_args!("own"), &mut own)?;
            own
        }
        None => default.clone(),
    };
    let passthrough = match field::<Presentation>(m, "passthrough")? {
        Some(mut passthrough) => {
            judge(format_args!("passthrough"), &mut passthrough)?;
            passthrough
        }
        None => default,
    };
    Ok(indexed(families, own, passthrough, false))
}

/// A [`Binding`] of `families` (in precedence order) with its prefix index: each prefix to the first
/// row that carries it, and the longest prefix's byte length, so a call finds its row by key.
pub(crate) fn indexed(
    families: Vec<Family>,
    own: Presentation,
    passthrough: Presentation,
    query: bool,
) -> Binding {
    let mut index = BTreeMap::new();
    for (row, family) in families.iter().enumerate() {
        index.entry(family.prefix.clone()).or_insert(row);
    }
    let longest = families
        .iter()
        .map(|family| family.prefix.len())
        .max()
        .unwrap_or(0);
    Binding {
        families,
        own,
        passthrough,
        query,
        index,
        longest,
        user: None,
    }
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
