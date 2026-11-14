// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STYLES AND THEIR BINDINGS: `open_outbound` binds one style to its credential and settings
//! ([`open_binding`]); the per-request call presents through the binding ([`Binding`]) in either
//! credential mode — the operator's own, or the caller's verified credential
//! ([`Binding::present_passthrough`], [`busbar_contract::abi::auth::STYLE_CALLER_CREDENTIAL`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use busbar_contract::abi::sdk::auth_kit::json_error;
use serde::de::{self, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::present::{
    trim_ows, Family, Field, Mode, Pick, Presentation, StaticScheme, BEARER_HEADER,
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

/// The text `args` spell, composed once. It is called only where a refusal or a diagnostic is
/// worded (a binding refused, a credential that cannot be presented), never for a request that is
/// served.
pub(crate) fn formatted(args: fmt::Arguments<'_>) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a refusal's or a diagnostic's text is composed once, only when a binding is refused or a credential cannot be presented"
    )]
    let text: String = fmt::format(args);
    text
}

/// What a settings document holds: its keys (sorted, a repeated key keeping its last value), each
/// value left as the JSON text it was written as, read into its type only when a style asks for it.
#[derive(Debug, Default)]
pub(crate) struct Settings(BTreeMap<String, Box<RawValue>>);

impl Settings {
    /// The keys, in order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    /// The raw JSON text of `key`'s value.
    fn get(&self, key: &str) -> Option<&RawValue> {
        self.0.get(key).map(|raw| &**raw)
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
        while let Some((key, raw)) = map.next_entry::<String, Box<RawValue>>()? {
            keys.insert(key, raw);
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
    match serde_json::from_slice::<Document>(bytes) {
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

/// One refusal per key `style` does not read, naming it, in the settings' key order.
fn unknown_keys(m: &Settings, keys: &[&str]) -> Vec<Refusal> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusals of one refused binding are gathered once, on the open path"
    )]
    let refusals: Vec<Refusal> = m
        .keys()
        .filter(|k| !keys.contains(&k.as_str()) && !PROVIDER_KEYS.contains(&k.as_str()))
        .map(|k| settings_refusal(format_args!("unknown key `{}`", k.escape_default())))
        .collect();
    refusals
}

/// One finding that refuses a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The credential is invalid: the kernel wraps it in `<style> credential (from <src>) is
    /// invalid:`.
    Credential(Cow<'static, str>),
    /// The settings are: the kernel prefixes `provider '<p>' `.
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
    /// The line `open_outbound` answers.
    pub fn line(&self) -> String {
        formatted(format_args!("{self}"))
    }
}

/// A settings finding worded by `args`.
fn settings_refusal(args: fmt::Arguments<'_>) -> Refusal {
    Refusal::Settings(Cow::Owned(formatted(args)))
}

/// A credential a binding could not present for bytes invalid in a header value, as the
/// diagnostic it raises. `S` is the text of its names: owned where a binding keeps the note, a
/// borrow of the binding's own names where a request raises it and drops it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note<S = String> {
    /// A static header omitted for invalid bytes (`diag::APIKEY_INVALID_BYTES`, `BUSBAR-4013`),
    /// naming the header.
    Header(S),
    /// A bearer omitted for invalid bytes (`diag::AUTH_INVALID_HEADER_BYTES`, `BUSBAR-7087`),
    /// naming the protocol.
    Bearer(S),
    /// A credential-family table's credential omitted for invalid bytes, naming the protocol, then
    /// the header.
    Family(S, S),
    /// A query-parameter credential ([`QUERY_KEY`]) omitted for invalid bytes, naming the
    /// parameter. It raises the same diagnostic id as [`Note::Header`] (`BUSBAR-4013`, whose text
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

impl Note<&str> {
    /// The note with its names owned.
    fn to_owned_note(&self) -> Note {
        match *self {
            Note::Header(h) => Note::Header(h.to_owned()),
            Note::Bearer(p) => Note::Bearer(p.to_owned()),
            Note::Family(p, h) => Note::Family(p.to_owned(), h.to_owned()),
            Note::Query(p) => Note::Query(p.to_owned()),
        }
    }
}

/// One open binding: the scheme, the fields its own credential presents (built once), and the
/// protocol its notes name.
pub struct Binding {
    scheme: StaticScheme,
    own: Vec<Field>,
    /// The presentation the operator's own credential selected when it would have been carried but
    /// cannot be (none when it presents, or when there is no credential): the note it raises on
    /// each request is read from the scheme and the protocol, not kept.
    own_pick: Option<Pick>,
    query: bool,
    protocol: String,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding")
            .field("own", &self.own.len())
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

    /// The fields the binding's own credential presents (empty: no header) — [`Mode::Own`].
    pub fn own(&self) -> &[Field] {
        &self.own
    }

    /// The note the binding's own credential raises on EACH request it presents nothing for.
    pub fn own_note(&self) -> Option<Note<&str>> {
        self.own_pick.map(|pick| self.note(pick, Mode::Own))
    }

    /// Present a caller's `credential` by reference — [`Mode::Passthrough`], the per-request path:
    /// `emit(name, value)` once, or never (no credential, or one that cannot be presented).
    /// Answers whether it emitted.
    pub fn present_passthrough(&self, credential: &str, emit: impl FnOnce(&[u8], &[u8])) -> bool {
        !credential.is_empty()
            && self
                .scheme
                .present_with(credential, Mode::Passthrough, emit)
    }

    /// The note for a caller's `credential` that [`Self::present_passthrough`] presented as
    /// nothing; none for an empty one (no credential, nothing to report).
    #[cfg(test)]
    pub fn passthrough_note(&self, credential: &str) -> Option<Note> {
        self.passthrough_note_ref(credential)
            .map(|note| note.to_owned_note())
    }

    /// [`Self::passthrough_note`], its names borrowed from the binding: what a request raises,
    /// with no copy of the names.
    pub(crate) fn passthrough_note_ref(&self, credential: &str) -> Option<Note<&str>> {
        (!self.scheme.empty_after_trim(credential, Mode::Passthrough)).then(|| {
            unpresented(
                &self.scheme,
                credential,
                (Mode::Passthrough, self.query),
                &self.protocol,
            )
        })
    }
}

/// The settings object (`{}` when absent).
fn object(settings: Option<&[u8]>) -> Result<Settings, Refusal> {
    let Some(bytes) = settings.filter(|b| !b.is_empty()) else {
        return Ok(Settings::default());
    };
    match serde_json::from_slice::<Document>(bytes) {
        Ok(Document::Object(m)) => Ok(m),
        Ok(Document::Other) => Err(Refusal::Settings(Cow::Borrowed(
            "outbound auth settings must be a JSON object",
        ))),
        Err(e) => Err(Refusal::Settings(Cow::Owned(json_error(
            "outbound auth settings are not JSON",
        )(e)))),
    }
}

/// `e` as a value-level decode reports it: serde's words with no document position (a setting's
/// value is read from its own text, but the finding it raises names no line or column).
fn positionless(e: &serde_json::Error) -> serde_json::Error {
    let text = formatted(format_args!("{e}"));
    let words = match text.rfind(" at line ") {
        Some(cut) => &text[..cut],
        None => text.as_str(),
    };
    <serde_json::Error as de::Error>::custom(words)
}

fn field<T: DeserializeOwned>(m: &Settings, key: &str) -> Result<Option<T>, Refusal> {
    let Some(raw) = m.get(key) else {
        return Ok(None);
    };
    if raw.get() == "null" {
        return Ok(None);
    }
    serde_json::from_str::<T>(raw.get()).map(Some).map_err(|e| {
        let why = json_error("is invalid")(positionless(&e));
        settings_refusal(format_args!("outbound auth setting `{key}` {why}"))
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
    !name.is_empty()
        && busbar_contract::header::is_header_name_token(name.as_bytes())
        && !name.contains(['&', '#'])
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
    if !busbar_contract::header::is_header_name_token(name.as_bytes()) {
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

/// The note for a non-empty credential the selected static presentation could not emit.
fn unpresented<'a>(
    scheme: &'a StaticScheme,
    credential: &str,
    (mode, query): (Mode, bool),
    protocol: &'a str,
) -> Note<&'a str> {
    let p = scheme.presentation(credential, mode);
    let field_name = p.header.as_deref().unwrap_or(BEARER_HEADER);
    if query {
        Note::Query(field_name)
    } else if !scheme.families.is_empty() {
        Note::Family(protocol, field_name)
    } else if p.header.is_some() {
        Note::Header(field_name)
    } else {
        Note::Bearer(protocol)
    }
}

/// Bind `style` to `credential` under `settings` — `open_outbound`'s body. Never touches the
/// network.
///
/// # Errors
///
/// The findings that refuse the binding, in 1.5.5's check order: settings that are not a JSON
/// object, else every key a served style does not read, else the first other finding (the
/// credential's encoding, then the style and the settings' values).
pub fn open_binding(
    style: &str,
    credential: Option<&[u8]>,
    settings: Option<&[u8]>,
) -> Result<Binding, Vec<Refusal>> {
    let m = object(settings).map_err(|r| vec![r])?;
    if let Some(keys) = style_keys(style) {
        let unknown = unknown_keys(&m, keys);
        if !unknown.is_empty() {
            return Err(unknown);
        }
    }
    let credential_text = match credential.map(std::str::from_utf8) {
        None => None,
        Some(Ok(s)) => Some(s),
        Some(Err(_)) => {
            return Err(vec![Refusal::Credential(Cow::Borrowed(
                "the credential is not UTF-8",
            ))])
        }
    };
    let scheme = static_scheme(style, &m).map_err(|r| vec![r])?;
    let protocol = text(&m, "protocol")
        .map_err(|r| vec![r])?
        .unwrap_or_default();
    if protocol.chars().any(char::is_control) {
        return Err(vec![Refusal::Settings(Cow::Borrowed(
            "outbound auth setting `protocol` has a control character",
        ))]);
    }

    let credential_text = credential_text.unwrap_or("");
    let own = if trim_ows(credential_text).is_empty() {
        Vec::new()
    } else {
        scheme.present(credential_text, Mode::Own)
    };
    let own_note =
        (!scheme.empty_after_trim(credential_text, Mode::Own) && own.is_empty()).then(|| {
            unpresented(
                &scheme,
                credential_text,
                (Mode::Own, style == QUERY_KEY),
                &protocol,
            )
            .to_owned_note()
        });
    Ok(Binding {
        scheme,
        own,
        own_pick,
        query: style == QUERY_KEY,
        protocol,
    })
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
