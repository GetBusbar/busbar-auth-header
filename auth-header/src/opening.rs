// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time settings validation and binding construction, including dropping legacy `protocol`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::marker::PhantomData;

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::http1;
use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::present::{
    Binding, Family, Presentation, API_KEY, BASIC, BEARER, QUERY_KEY, QUERY_KEY_DEFAULT_PARAM,
};

const RAW_KEYS: &[&str] = &["header", "families", "own", "passthrough"];
const BEARER_KEYS: &[&str] = &["families", "own", "passthrough"];
const QUERY_KEYS: &[&str] = &["param"];
const BASIC_KEYS: &[&str] = &["user"];
const LEGACY_PROTOCOL: &str = "protocol";

type Refusal = String;

fn refusal(args: fmt::Arguments<'_>) -> Refusal {
    format!("settings: {args}")
}

type Settings<'a> = BTreeMap<String, &'a RawValue>;

#[cfg(test)]
pub(crate) fn known_key(key: &str) -> bool {
    key == LEGACY_PROTOCOL
        || [RAW_KEYS, BEARER_KEYS, QUERY_KEYS, BASIC_KEYS]
            .iter()
            .any(|keys| keys.contains(&key))
}

fn object(settings: Option<&[u8]>) -> Result<Settings<'_>, Refusal> {
    let Some(bytes) = settings.filter(|b| !b.is_empty()) else {
        return Ok(Settings::new());
    };
    serde_json::from_slice(bytes).map_err(|e| {
        refusal(format_args!(
            "outbound auth settings {}",
            if e.is_data() {
                "must be a JSON object"
            } else {
                "are not JSON: it is not well-formed JSON (the decoder's text is withheld)"
            }
        ))
    })
}

/// Return a safe decode error withholding input fragments/positions and escaping control chars.
#[cold]
pub(crate) fn decode_words(e: &serde_json::Error) -> Cow<'static, str> {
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

fn field<T: DeserializeOwned>(m: &Settings<'_>, key: &str) -> Result<Option<T>, Refusal> {
    match m.get(key).map(|value| value.get()) {
        None | Some("null") => Ok(None),
        Some(raw) => serde_json::from_str(raw).map(Some).map_err(|e| {
            refusal(format_args!(
                "outbound auth setting `{key}` is invalid: {}",
                decode_words(&e)
            ))
        }),
    }
}

/// Require a JSON object so derived structs cannot deserialize from positional arrays.
pub(crate) struct Obj<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Map<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
            type Value = T;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }
        d.deserialize_map(Map(PhantomData)).map(Obj)
    }
}

fn text(m: &Settings<'_>, key: &str) -> Result<Option<String>, Refusal> {
    match field::<String>(m, key)? {
        Some(s) if s.trim().is_empty() => Err(blank(format_args!("{key}"))),
        other => Ok(other),
    }
}

fn blank(setting: fmt::Arguments<'_>) -> Refusal {
    refusal(format_args!(
        "outbound auth setting `{setting}` must not be blank"
    ))
}

/// Validate RFC 9110 token syntax, lowercase, and reject hop-by-hop/framing headers as credential carriers.
fn header_name(setting: fmt::Arguments<'_>, p: &mut Presentation) -> Result<(), Refusal> {
    let Some(name) = p.header.as_mut() else {
        return Ok(());
    };
    if !http1::is_token(name) {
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

/// Validate header name and refuse `trim_start` on bearer presentations rather than ignoring it.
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

#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) binding: Binding,
    /// Canonical JSON settings after stripping legacy `protocol`, or `None` if already canonical.
    pub(crate) settled: Option<String>,
}

fn canonical(m: &Settings<'_>) -> Result<String, Refusal> {
    let mut out = String::from("{");
    for (at, (key, value)) in m.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        let quoted = serde_json::to_string(key)
            .map_err(|_| refusal(format_args!("a settings key cannot be written back")))?;
        out.push_str(&quoted);
        out.push(':');
        out.push_str(value.get());
    }
    out.push('}');
    Ok(out)
}

/// Write canonical `{style, credential?, settings}` JSON; `style` is a validated ASCII style token.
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

pub(crate) fn report_dropped(h: &impl HostExt) {
    h.log(
        level::INFO,
        "settings.protocol: not a setting of any header style; dropped",
    );
}

pub(crate) fn open_binding(style: &str, settings: Option<&[u8]>) -> Result<Opened, Refusal> {
    let mut m = object(settings)?;
    let keys = match style {
        BEARER => BEARER_KEYS,
        API_KEY => RAW_KEYS,
        QUERY_KEY => QUERY_KEYS,
        BASIC => BASIC_KEYS,
        other => {
            return Err(refusal(format_args!(
                "outbound auth style `{}` is not served by this plugin",
                other.escape_default()
            )))
        }
    };
    let dropped_protocol = m.remove(LEGACY_PROTOCOL).is_some();
    let unknown: Vec<Refusal> = m
        .keys()
        .filter(|k| !keys.contains(&k.as_str()))
        .map(|k| refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect();
    if !unknown.is_empty() {
        return Err(unknown.join("\n"));
    }
    let binding = bind(style, &m)?;
    let settled = if dropped_protocol {
        Some(canonical(&m)?)
    } else {
        None
    };
    Ok(Opened { binding, settled })
}

fn bind(style: &str, m: &Settings<'_>) -> Result<Binding, Refusal> {
    if style == QUERY_KEY {
        let param = text(m, "param")?.unwrap_or_else(|| QUERY_KEY_DEFAULT_PARAM.to_owned());
        if !http1::is_token(&param) || param.contains(['&', '#']) {
            return Err(refusal(format_args!(
                "outbound auth setting `param` is not a query parameter name"
            )));
        }
        return Ok(indexed(Vec::new(), Presentation::raw(param), None, true));
    }
    if style == BASIC {
        // RFC 7617 §2 forbids `:` and ASCII control characters in user-id.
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
        if user.bytes().any(|b| b.is_ascii_control()) {
            return Err(refusal(format_args!(
                "outbound auth setting `user` must not contain a control character (RFC 7617)"
            )));
        }
        let mut binding = indexed(Vec::new(), Presentation::BEARER, None, false);
        binding.user = Some(user);
        return Ok(binding);
    }
    let mut default = if style == BEARER {
        Presentation::BEARER
    } else {
        Presentation::raw(text(m, "header")?.unwrap_or_else(|| style.to_owned()))
    };
    header_name(format_args!("header"), &mut default)?;
    let mut families: Vec<Family> = field::<Vec<Obj<Family>>>(m, "families")?
        .unwrap_or_default()
        .into_iter()
        .map(|row| row.0)
        .collect();
    for (i, family) in families.iter_mut().enumerate() {
        if family.prefix.trim().is_empty() {
            return Err(blank(format_args!("families[{i}].prefix")));
        }
        // Leading whitespace is trimmed before prefix matching, so a whitespace-leading prefix is unreachable.
        if family.prefix.starts_with(char::is_whitespace) {
            return Err(refusal(format_args!(
                "outbound auth setting `families[{i}].prefix` must not start with whitespace"
            )));
        }
        judge(format_args!("families[{i}]"), &mut family.presented)?;
    }
    let mut own = field::<Obj<Presentation>>(m, "own")?.map(|o| o.0);
    if let Some(presentation) = &mut own {
        judge(format_args!("own"), presentation)?;
    }
    let mut passthrough = field::<Obj<Presentation>>(m, "passthrough")?.map(|o| o.0);
    if let Some(presentation) = &mut passthrough {
        judge(format_args!("passthrough"), presentation)?;
    }
    let (own, passthrough) = match own {
        Some(own) => (own, Some(passthrough.unwrap_or(default))),
        None => (default, passthrough),
    };
    Ok(indexed(families, own, passthrough, false))
}

pub(crate) fn indexed(
    families: Vec<Family>,
    own: Presentation,
    passthrough: Option<Presentation>,
    query: bool,
) -> Binding {
    let mut by_prefix = BTreeMap::new();
    for (row, family) in families.into_iter().enumerate() {
        by_prefix
            .entry(family.prefix)
            .or_insert((row, family.presented));
    }
    let mut prefix_lengths: Vec<_> = by_prefix
        .keys()
        .map(String::len)
        .filter(|&n| n != 0)
        .collect();
    prefix_lengths.sort();
    prefix_lengths.dedup();
    Binding {
        families: by_prefix,
        own,
        passthrough,
        query,
        prefix_lengths,
        user: None,
    }
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
