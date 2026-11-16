// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STYLES AND THEIR BINDINGS: an instance binds one style to its settings ([`open_binding`]); the
//! per-request `outbound` call presents through the binding ([`Binding`]) in either credential mode: the
//! operator's own credential ([`Binding::present_own`], read through custody on each call), or the
//! caller's verified credential ([`Binding::present_passthrough`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

use crate::present::{
    is_header_name_token, Family, Mode, Pick, Presentation, StaticScheme, BEARER_HEADER,
};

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
/// The keys `api-key` and `x-goog-api-key` read.
const RAW_KEYS: &[&str] = &["header", "families", "own", "passthrough", "protocol"];
/// The keys `bearer` reads (its header is always `authorization`).
const BEARER_KEYS: &[&str] = &["families", "own", "passthrough", "protocol"];
/// The keys `query-key` reads.
const QUERY_KEYS: &[&str] = &["param"];

/// Refusal and diagnostic text is worded in the cold sibling (LR-157).
pub(crate) use crate::cold::formatted;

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

/// A settings blob as the object it must be: empty is `{}`, and `None` is anything else (not JSON,
/// or JSON that is not an object).
pub(crate) fn parse_object(bytes: &[u8]) -> Option<Settings> {
    if bytes.is_empty() {
        return Some(Settings::default());
    }
    match sonic_rs::from_slice::<Document>(bytes) {
        Ok(Document::Object(m)) => Some(m),
        Ok(Document::Other) | Err(_) => None,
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
pub(crate) fn known_key(key: &str) -> bool {
    [RAW_KEYS, BEARER_KEYS, QUERY_KEYS, PROVIDER_KEYS]
        .iter()
        .any(|keys| keys.contains(&key))
}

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

/// One bound style: the scheme and the protocol its notes name. It holds no credential: the own
/// credential is read through custody on every call, the caller's is lent with the call.
pub struct Binding {
    scheme: StaticScheme,
    query: bool,
    protocol: String,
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

    /// The note the own `credential` raises on EACH request it presents nothing for: none for a blank
    /// credential (keyless is not a fault) or one that presents.
    pub fn own_note(&self, credential: &str) -> Option<Note<&str>> {
        (!self.scheme.empty_after_trim(credential, Mode::Own)
            && !self.scheme.present_with(credential, Mode::Own, |_, _| {}))
        .then(|| self.note(self.scheme.pick(credential), Mode::Own))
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

    /// The note for a caller's `credential` that [`Self::present_passthrough`] presented as
    /// nothing; none for an empty one (no credential, nothing to report). It names the binding's
    /// own header and protocol by reference.
    pub fn passthrough_note(&self, credential: &str) -> Option<Note<&str>> {
        (!self.scheme.empty_after_trim(credential, Mode::Passthrough))
            .then(|| self.note(self.scheme.pick(credential), Mode::Passthrough))
    }

    /// The note for a non-empty credential whose selected static presentation could not emit.
    fn note(&self, pick: Pick, mode: Mode) -> Note<&str> {
        let p = self.scheme.presentation_of(pick, mode);
        let field_name = p.header.as_deref().unwrap_or(BEARER_HEADER);
        if self.query {
            Note::Query(field_name)
        } else if self.scheme.has_families() {
            Note::Family(self.protocol.as_str(), field_name)
        } else if p.header.is_some() {
            Note::Header(field_name)
        } else {
            Note::Bearer(self.protocol.as_str())
        }
    }
}

/// The settings object (`{}` when absent).
fn object(settings: Option<&[u8]>) -> Result<Settings, Refusal> {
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
pub(crate) fn data_words(e: &sonic_rs::Error) -> String {
    let text = formatted(format_args!("{e}"));
    let cut = text
        .find(" at line ")
        .or_else(|| text.find(" at position "))
        .unwrap_or(text.len());
    let words = &text[..cut];
    if words.starts_with("missing field `") || words.starts_with("unknown field `") {
        words.to_string()
    } else {
        "a field is missing or has the wrong type (the decoder's text is withheld)".to_string()
    }
}

fn field<T: DeserializeOwned>(m: &Settings, key: &str) -> Result<Option<T>, Refusal> {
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
fn blank(setting: fmt::Arguments<'_>) -> Refusal {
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
pub fn open_binding(style: &str, settings: Option<&[u8]>) -> Result<Binding, Vec<Refusal>> {
    let m = object(settings).map_err(|r| vec![r])?;
    if let Some(keys) = style_keys(style) {
        let unknown = crate::opening::unknown_keys(&m, keys);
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

    Ok(Binding {
        scheme,
        query: style == QUERY_KEY,
        protocol,
    })
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
