// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BINDING-OPEN WORK, outside the request-path marker (LR-157): what runs once when an instance
//! opens, never per request. The settings document is judged and bound to its style
//! ([`open_binding`]), and every diagnostic line the binding can raise is worded here, once, so a
//! request that cannot present its credential logs a line it borrows instead of composing one.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::de::{self, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

use crate::instance::diag;
use crate::present::{is_header_name_token, Family, Mode, Pick, Presentation, StaticScheme};
use crate::style::{
    formatted, note_for, settings_refusal, Binding, Cause, Note, NoteLine, NoteLines, Refusal,
    API_KEY, BEARER, PROVIDER_KEYS, QUERY_KEY, QUERY_KEY_DEFAULT_PARAM, X_GOOG_API_KEY,
};

/// The keys `api-key` and `x-goog-api-key` read.
const RAW_KEYS: &[&str] = &["header", "families", "own", "passthrough", "protocol"];
/// The keys `bearer` reads (its header is always `authorization`).
const BEARER_KEYS: &[&str] = &["families", "own", "passthrough", "protocol"];
/// The keys `query-key` reads.
const QUERY_KEYS: &[&str] = &["param"];

/// What a settings document holds: its keys (sorted, a repeated key keeping its last value), each
/// value left as the JSON text it was written as, read into its type only when a style asks for it.
#[derive(Debug, Default)]
pub(crate) struct Settings(BTreeMap<String, String>);

impl Settings {
    /// The keys, in order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    /// The JSON text of `key`'s value.
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
}

/// A parsed settings document: an object, or some other JSON value.
enum Document {
    Object(Settings),
    Other,
}

impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DocumentVisitor)
    }
}

/// Reads any JSON value, keeping an object's keys and its values' raw text.
struct DocumentVisitor;

impl<'de> Visitor<'de> for DocumentVisitor {
    type Value = Document;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Document, E> {
        Ok(Document::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Document, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Document::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Document, A::Error> {
        let mut keys = BTreeMap::new();
        while let Some((key, value)) = map.next_entry::<String, sonic_rs::Value>()? {
            let text = sonic_rs::to_string(&value).map_err(de::Error::custom)?;
            keys.insert(key, text);
        }
        Ok(Document::Object(Settings(keys)))
    }
}

/// The keys `style` reads, `None` for a style this plugin does not serve.
fn style_keys(style: &str) -> Option<&'static [&'static str]> {
    match style {
        BEARER => Some(BEARER_KEYS),
        API_KEY | X_GOOG_API_KEY => Some(RAW_KEYS),
        QUERY_KEY => Some(QUERY_KEYS),
        _ => None,
    }
}

/// Whether some style reads `key`, or the kernel writes it into every style's settings.
#[cfg(test)]
pub(crate) fn known_key(key: &str) -> bool {
    [RAW_KEYS, BEARER_KEYS, QUERY_KEYS, PROVIDER_KEYS]
        .iter()
        .any(|keys| keys.contains(&key))
}

/// One refusal per key `style` does not read, naming it, in the settings' key order: the refusals
/// of one refused binding, gathered once on the open path.
pub(crate) fn unknown_keys(m: &Settings, keys: &[&str]) -> Vec<Refusal> {
    m.keys()
        .filter(|k| !keys.contains(&k.as_str()) && !PROVIDER_KEYS.contains(&k.as_str()))
        .map(|k| settings_refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect()
}

/// The settings object (`{}` when absent).
pub(crate) fn object(settings: Option<&[u8]>) -> Result<Settings, Refusal> {
    let Some(bytes) = settings.filter(|b| !b.is_empty()) else {
        return Ok(Settings::default());
    };
    match sonic_rs::from_slice::<Document>(bytes) {
        Ok(Document::Object(m)) => Ok(m),
        Ok(Document::Other) => Err(Refusal::Settings(Cow::Borrowed(
            "outbound auth settings must be a JSON object",
        ))),
        Err(_) => Err(Refusal::Settings(Cow::Borrowed(
            "outbound auth settings are not JSON: it is not well-formed JSON (the decoder's text is withheld)",
        ))),
    }
}

/// The words a value-level decode failure may show: serde's own for a missing or unknown field (they
/// name a key, never a value), else the class only. The decoder's text can quote a value, so it is
/// withheld, and no document position is named.
#[cold]
pub(crate) fn data_words(e: &sonic_rs::Error) -> Cow<'static, str> {
    let mut text = formatted(format_args!("{e}"));
    let cut = text
        .find(" at line ")
        .or_else(|| text.find(" at position "))
        .unwrap_or(text.len());
    let words = &text[..cut];
    if words.starts_with("missing field `") || words.starts_with("unknown field `") {
        text.truncate(cut);
        Cow::Owned(text)
    } else {
        Cow::Borrowed("a field is missing or has the wrong type (the decoder's text is withheld)")
    }
}

pub(crate) fn field<T: DeserializeOwned>(m: &Settings, key: &str) -> Result<Option<T>, Refusal> {
    let Some(raw) = m.get(key) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    sonic_rs::from_str::<T>(raw).map(Some).map_err(|e| {
        let why = data_words(&e);
        settings_refusal(format_args!(
            "outbound auth setting `{key}` is invalid: {why}"
        ))
    })
}

/// A string setting: absent (or null) is `None`; present but blank is refused by name.
fn text(m: &Settings, key: &str) -> Result<Option<String>, Refusal> {
    match field::<String>(m, key)? {
        Some(s) if s.trim().is_empty() => Err(blank(format_args!("{key}"))),
        other => Ok(other),
    }
}

/// The refusal for a blank string setting (`setting`: its name as the operator wrote it).
pub(crate) fn blank(setting: fmt::Arguments<'_>) -> Refusal {
    settings_refusal(format_args!(
        "outbound auth setting `{setting}` must not be blank"
    ))
}

/// Whether `name` is a query parameter name this plugin will present: non-empty, an RFC 9110 token
/// and free of `&` and `#` (the host percent-encodes the name and the value it appends).
fn is_param_name(name: &str) -> bool {
    !name.is_empty() && is_header_name_token(name.as_bytes()) && !name.contains(['&', '#'])
}

/// The raw-header presentation of a style whose header the settings may name (`header`, else
/// `fallback`).
fn raw_presentation(m: &Settings, fallback: &'static str) -> Result<Presentation, Refusal> {
    Ok(match text(m, "header")? {
        Some(header) => Presentation::raw(header),
        None => Presentation::raw(fallback),
    })
}

/// A style's scheme: its default presentation, overridden by the settings.
fn static_scheme(style: &str, m: &Settings) -> Result<StaticScheme, Refusal> {
    if style == QUERY_KEY {
        let presentation = match text(m, "param")? {
            Some(param) if !is_param_name(&param) => {
                return Err(Refusal::Settings(Cow::Borrowed(
                    "outbound auth setting `param` is not a query parameter name",
                )))
            }
            Some(param) => Presentation::raw(param),
            None => Presentation::raw(QUERY_KEY_DEFAULT_PARAM),
        };
        return Ok(StaticScheme::uniform(presentation));
    }
    let mut default = match style {
        BEARER => Presentation::BEARER,
        API_KEY => raw_presentation(m, API_KEY)?,
        X_GOOG_API_KEY => raw_presentation(m, X_GOOG_API_KEY)?,
        other => {
            return Err(settings_refusal(format_args!(
                "outbound auth style `{other}` is not served by this plugin"
            )))
        }
    };
    header_name(format_args!("header"), &mut default)?;
    let families = match field::<Vec<Family>>(m, "families")? {
        Some(mut families) => {
            for (i, family) in families.iter_mut().enumerate() {
                if family.prefix.trim().is_empty() {
                    return Err(blank(format_args!("families[{i}].prefix")));
                }
                // The credential is trimmed of leading whitespace before the prefix test, so a prefix
                // that starts with whitespace could never match: refuse the dead row.
                if family.prefix.starts_with(char::is_whitespace) {
                    return Err(settings_refusal(format_args!(
                        "outbound auth setting `families[{i}].prefix` must not start with whitespace"
                    )));
                }
                header_name(format_args!("families[{i}].header"), &mut family.presented)?;
                raw_trim(format_args!("families[{i}]"), &family.presented)?;
            }
            families
        }
        None => Vec::new(),
    };
    let own = match field::<Presentation>(m, "own")? {
        Some(mut own) => {
            header_name(format_args!("own.header"), &mut own)?;
            raw_trim(format_args!("own"), &own)?;
            own
        }
        None => default.clone(),
    };
    let passthrough = match field::<Presentation>(m, "passthrough")? {
        Some(mut passthrough) => {
            header_name(format_args!("passthrough.header"), &mut passthrough)?;
            raw_trim(format_args!("passthrough"), &passthrough)?;
            passthrough
        }
        None => default,
    };
    Ok(StaticScheme::new(families, own, passthrough))
}

/// A header name the settings supply (`setting`), judged here as a credential carrier alongside
/// the RFC 9110 token rule: lower-cased, and refused when it names message framing, routing or
/// connection control.
fn header_name(setting: fmt::Arguments<'_>, p: &mut Presentation) -> Result<(), Refusal> {
    let Some(name) = p.header.as_mut() else {
        return Ok(());
    };
    if !is_header_name_token(name.as_bytes()) {
        return Err(settings_refusal(format_args!(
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
        return Err(settings_refusal(format_args!(
            "outbound auth setting `{setting}` names an HTTP framing, routing or connection-control field, not a credential carrier"
        )));
    }
    Ok(())
}

/// `trim_start` applies to a raw header only: a presentation `setting` names with no `header` is a
/// bearer, which is never trimmed, so a `trim_start` there is refused rather than silently ignored.
fn raw_trim(setting: fmt::Arguments<'_>, p: &Presentation) -> Result<(), Refusal> {
    if p.trim_start && p.header.is_none() {
        return Err(settings_refusal(format_args!(
            "outbound auth setting `{setting}.trim_start` applies only to a raw header: \
             `{setting}` names no `header`, so it presents a bearer"
        )));
    }
    Ok(())
}

/// Bind `style` under `settings`. Never touches the network and never sees a credential.
///
/// # Errors
///
/// The findings that refuse the binding, in 1.5.5's check order: settings that are not a JSON
/// object, else every key a served style does not read, else the first other finding (the style, then
/// the settings' values).
pub(crate) fn open_binding(style: &str, settings: Option<&[u8]>) -> Result<Binding, Vec<Refusal>> {
    let m = object(settings).map_err(|r| vec![r])?;
    if let Some(keys) = style_keys(style) {
        let unknown = unknown_keys(&m, keys);
        if !unknown.is_empty() {
            return Err(unknown);
        }
    }
    let scheme = static_scheme(style, &m).map_err(|r| vec![r])?;
    let protocol = text(&m, "protocol")
        .map_err(|r| vec![r])?
        .unwrap_or_default();
    if protocol.chars().any(char::is_control) {
        return Err(vec![Refusal::Settings(Cow::Borrowed(
            "outbound auth setting `protocol` has a control character",
        ))]);
    }

    let query = style == QUERY_KEY;
    let lines = note_lines(&scheme, query, &protocol);
    Ok(Binding::new(scheme, query, protocol, lines))
}

/// The diagnostic a note raises for `cause`: its error number, then the message and the line's
/// named values as ` name=value` (names and reasons only, never credential bytes). A caller
/// credential that is not valid UTF-8 says so, in place of 1.5.5's reason (it need hold no control
/// character).
fn note_line<S: AsRef<str>>(n: &Note<S>, cause: Cause) -> (u16, String) {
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
    (number, [head, what, tail, first, sep, second].concat())
}

/// One diagnostic line, worded for `note` and `cause`.
fn line(note: &Note<&str>, cause: Cause) -> NoteLine {
    let (number, text) = note_line(note, cause);
    NoteLine {
        number,
        text: Arc::from(text),
    }
}

/// Every line a binding can raise: per credential-family row, and per mode's default presentation,
/// one for each [`Cause`]. A note names only the binding's own header, parameter and protocol, so
/// the set is fixed when the binding opens.
fn note_lines(scheme: &StaticScheme, query: bool, protocol: &str) -> NoteLines {
    let families = scheme.has_families();
    let pair = |p: &Presentation| {
        let note = note_for(p, query, families, protocol);
        [line(&note, Cause::InvalidByte), line(&note, Cause::NotUtf8)]
    };
    NoteLines {
        families: (0..scheme.family_count())
            .map(|row| pair(scheme.presentation_of(Pick::Family(row), Mode::Own)))
            .collect(),
        own: pair(&scheme.own),
        passthrough: pair(&scheme.passthrough),
    }
}
