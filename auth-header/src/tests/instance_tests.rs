// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE over its pure parts: the config judgement (`Header::from_config`, shared by `check`
//! and `open`) and the whole `outbound` answer (`answer`, over a real `Reply`), both credential
//! modes. The Need-driven call and describe/open/close run through the SDK's auth suite in the
//! plugin crate's `tests/suite.rs`.

use super::*;

use busbar_plugin_abi::records::{tag, FactRec};

#[test]
fn lossy_caller_text_uses_shared_byte_custody() {
    for raw in [
        &b"sk-\xff\xfe\xe2\x82x"[..],
        b"\xf0\x9f\x92",
        b"\xffvalid\xff",
    ] {
        let text: busbar_plugin_abi::secure::SecureVec = lossy(raw);
        assert_eq!(text.as_slice(), String::from_utf8_lossy(raw).as_bytes());
    }
}

/// One answer, decoded: the fields it presented as `(tag, name, value)` and its facts.
#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    fields: Vec<(u16, String, String)>,
    facts: Vec<(u32, u64)>,
}

fn decode(reply: &Reply) -> Decoded {
    let mut decoded = Decoded {
        fields: Vec::new(),
        facts: Vec::new(),
    };
    for rec in Records::new(reply.as_bytes()) {
        let rec = rec.expect("the answer is well framed");
        match rec.tag {
            tag::FACT => {
                let fact: FactRec = rec.pod().expect("a fact");
                decoded.facts.push((fact.key, fact.value));
            }
            t => {
                let (name, value) = rec.pair().expect("a field is a pair");
                decoded.fields.push((
                    t,
                    name.to_string(),
                    String::from_utf8(value.to_vec()).expect("a header value is text"),
                ));
            }
        }
    }
    decoded
}

fn header(style: &str, settings: &str) -> Header {
    let config = format!(r#"{{"style":"{style}","settings":{settings}}}"#);
    Header::from_config(config.as_bytes()).expect("the instance opens")
}

fn refusal(config: &str) -> (u32, String) {
    let fail = Header::from_config(config.as_bytes())
        .map(|_| ())
        .expect_err("the config is refused");
    (fail.code(), fail.text().to_string())
}

fn own(h: &Header, credential: &[u8]) -> Result<(Decoded, Option<Raised>), Fail> {
    let mut reply = Reply::new();
    let raised = answer(&h.binding, Source::Own(credential), &mut reply)?;
    Ok((decode(&reply), raised))
}

fn lent(h: &Header, name: &str, value: &[u8]) -> (Decoded, Option<Raised>) {
    let mut reply = Reply::new();
    let raised = answer(
        &h.binding,
        Source::Caller {
            header: name,
            value,
        },
        &mut reply,
    )
    .expect("a lent credential is answered");
    (decode(&reply), raised)
}

const SET_HEADER: u16 = auth::tag::SET_HEADER;
const SET_QUERY: u16 = auth::tag::SET_QUERY;
const CACHE_ZERO: (u32, u64) = (auth::F_CACHE_S, 0);

/// Every style presents its own credential and states `F_CACHE_S = 0`.
#[test]
fn each_style_presents_the_own_credential_and_states_cache_zero() {
    let cases = [
        (
            style::BEARER,
            "{}",
            SET_HEADER,
            "authorization",
            "Bearer sk-1",
        ),
        (
            style::API_KEY,
            r#"{"header":"x-api-key"}"#,
            SET_HEADER,
            "x-api-key",
            "sk-1",
        ),
        (
            style::X_GOOG_API_KEY,
            "{}",
            SET_HEADER,
            "x-goog-api-key",
            "sk-1",
        ),
        (
            style::QUERY_KEY,
            r#"{"param":"key"}"#,
            SET_QUERY,
            "key",
            "sk-1",
        ),
    ];
    for (name, settings, tag, field, value) in cases {
        let (decoded, raised) = own(&header(name, settings), b"sk-1").unwrap();
        assert_eq!(
            decoded,
            Decoded {
                fields: vec![(tag, field.to_string(), value.to_string())],
                facts: vec![CACHE_ZERO],
            },
            "{name}"
        );
        assert!(raised.is_none(), "{name}");
    }
}

/// A keyless binding, and a blank credential, present nothing and raise nothing.
#[test]
fn a_keyless_or_blank_credential_presents_nothing() {
    let (decoded, raised) = own(&header(style::BEARER, "{}"), b"").unwrap();
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    assert!(raised.is_none());
}

/// A caller's `authorization` credential loses its `Bearer ` scheme word and is presented in the
/// bound style; any other header's value is the credential as it came.
#[test]
fn a_callers_credential_is_presented_in_the_bound_style() {
    let (decoded, raised) = lent(
        &header(style::BEARER, "{}"),
        "authorization",
        b"Bearer caller-token",
    );
    assert_eq!(
        decoded.fields,
        vec![(
            SET_HEADER,
            "authorization".into(),
            "Bearer caller-token".into()
        )]
    );
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    assert!(raised.is_none());

    let (decoded, _) = lent(
        &header(style::X_GOOG_API_KEY, "{}"),
        "x-api-key",
        b"caller-key",
    );
    assert_eq!(
        decoded.fields,
        vec![(SET_HEADER, "x-goog-api-key".into(), "caller-key".into())]
    );

    let (decoded, _) = lent(
        &header(style::QUERY_KEY, r#"{"param":"key"}"#),
        "authorization",
        b"BEARER q",
    );
    assert_eq!(decoded.fields, vec![(SET_QUERY, "key".into(), "q".into())]);
}

/// A credential no header value may carry is omitted and raises its declared number, naming the
/// header and never the bytes; a caller credential that is not UTF-8 says so.
#[test]
fn an_unpresentable_credential_is_omitted_and_raises_its_number() {
    let (decoded, raised) = own(
        &header(style::API_KEY, r#"{"header":"x-api-key"}"#),
        b"zzq\n",
    )
    .unwrap();
    assert!(decoded.fields.is_empty());
    assert_eq!(decoded.facts, vec![CACHE_ZERO]);
    let raised = raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("x-api-key"), "{}", raised.text);
    assert!(
        !raised.text.contains("zzq"),
        "never the credential: {}",
        raised.text
    );

    let (decoded, raised) = own(&header(style::QUERY_KEY, r#"{"param":"key"}"#), b"k\n").unwrap();
    assert!(decoded.fields.is_empty());
    let raised = raised.expect("a note is raised");
    assert_eq!(raised.number, diag::APIKEY_INVALID_BYTES);
    assert!(raised.text.contains("param=key"), "{}", raised.text);

    let (_, raised) = lent(
        &header(style::BEARER, "{}"),
        "authorization",
        b"Bearer a\nb",
    );
    assert_eq!(
        raised.expect("a note").number,
        diag::AUTH_INVALID_HEADER_BYTES
    );

    let (decoded, raised) = lent(
        &header(style::BEARER, "{}"),
        "x-api-key",
        &[0xff, 0xfe, b'x'],
    );
    assert!(decoded.fields.is_empty());
    let raised = raised.expect("a note");
    assert_eq!(raised.number, diag::AUTH_INVALID_HEADER_BYTES);
    assert!(raised.text.contains("not valid UTF-8"), "{}", raised.text);
}

/// An own credential that is not UTF-8 is REFUSED R_CONFIG, naming the field only.
#[test]
fn an_own_credential_that_is_not_utf8_is_refused() {
    let fail = own(&header(style::BEARER, "{}"), &[0xff]).expect_err("refused");
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("credential"), "{}", fail.text());
}

/// The config judgement: the shape, then the style, then the settings, in the refusal's own words.
#[test]
fn the_config_judgement_refuses_by_name() {
    for config in [
        "[1]",
        "nope",
        r#"{"settings":{}}"#,
        r#"{"style":"bearer","extra":1}"#,
        r#"{"style":"bearer","credential":"sk-live"}"#,
        r#"{"style":"bearer","credential":{"$secret":1,"x":2}}"#,
        r#"{"style":"sigv4"}"#,
        r#"{"style":"bearer","settings":[1]}"#,
    ] {
        let (code, text) = refusal(config);
        assert_eq!(code, refused::R_CONFIG, "{config}");
        assert!(!text.contains("sk-live"), "never a value: {text}");
    }
    let (_, text) = refusal(r#"{"style":"bearer","settings":{"a":1,"b":2}}"#);
    assert!(text.contains("`a`") && text.contains("`b`"), "{text}");
    // A config that names a secret handle and the keys a style reads is accepted.
    for config in [
        r#"{"style":"bearer","credential":{"$secret":7}}"#,
        r#"{"style":"api-key","credential":{"$secret":7},"settings":{"header":"x-key","protocol":"p"}}"#,
        r#"{"style":"x-goog-api-key"}"#,
    ] {
        assert!(Header::from_config(config.as_bytes()).is_ok(), "{config}");
    }
}

/// The instance holds a handle, never the credential.
#[test]
fn an_instances_debug_never_prints_a_credential() {
    let h = Header::from_config(br#"{"style":"bearer","credential":{"$secret":7}}"#).unwrap();
    assert_eq!(h.secret.map(|s| s.0), Some(7));
    let shown = format!("{h:?}");
    assert!(!shown.contains("sk-"), "{shown}");
}

/// The four styles are exactly those the describe states, each `STYLE_PER_REQUEST`.
#[test]
fn the_style_flags_are_per_request_for_exactly_the_four_styles() {
    assert_eq!(STYLES, ["bearer", "api-key", "x-goog-api-key", "query-key"]);
    for style in STYLES {
        let body = style_flags(style);
        assert_eq!(body[..8], auth::STYLE_PER_REQUEST.to_le_bytes());
        assert_eq!(&body[8..], style.as_bytes());
    }
}
